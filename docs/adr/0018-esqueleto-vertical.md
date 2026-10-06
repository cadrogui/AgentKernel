# ADR-0018 · Esqueleto vertical: worker integrado, verificador mínimo y `akctl`

Estado: aceptada (provisional en los puntos marcados) · Fecha: 2026-10-06

## Contexto
Con `ak-store`, `ak-scheduler`, `ak-ledger` y `ak-drivers` mergeados faltaba unirlos: que un issue creado por un operador lo tome un worker, lo corra el driver de Claude Code, quede asentado, verificado y cerrado. No hay todavía API (E9-S1), reglas (E2-S1), sandbox (E3), compilador de contexto (E10) ni verificadores (E8). Además, el worker puede gastar la suscripción del usuario si se lanza por error contra la CLI real.

## Decisión

**Salvaguardas de gasto (no provisionales).**
- `ak-worker` no arranca sin `AK_CLAUDE_BIN` explícito. No hay valor por defecto ni búsqueda en el `PATH`: la ruta del binario (el `claude` falso de los tests o la CLI real) es una decisión del operador. Se valida antes de conectarse a la base.
- Tope diario `AK_MAX_RUNS_PER_DAY` (por defecto 5): antes de cada checkout se cuentan las corridas abiertas desde las 00:00 UTC en `runs` (todas, de cualquier worker; sobrevive a reinicios). Al alcanzarlo, el worker deja de tomar jobs, lo loguea y agrega una vez por día el evento `worker.daily_cap_reached`. Dos workers en paralelo pueden pasarse del tope en a lo sumo una corrida cada uno (la cuenta no se bloquea).

**Loop del worker** (`crates/ak-worker`, lib + binario).
- Cada vuelta: `reap_expired` → `schedule_actionable` → mientras haya cupo, `checkout_for_roles` (solo los roles cargados y no pausados) → corrida. **Provisional:** las dos primeras pasadas son del scheduler y deberían correr en `ak-server` (ADR-0013); se mudan cuando el server tenga su loop.
- Corrida: `start_run`; directorio de trabajo `AK_WORKSPACES_DIR/<run_id>` creado vacío (falla si existe); prompt y settings en `AK_WORKSPACES_DIR/.ak/<run_id>/` (fuera del `cwd`); heartbeat en paralelo cada `ttl/3`; `Profile::run` en `spawn_blocking` con el tope del rol (`run_timeout_secs`, o `AK_RUN_TIMEOUT_SECS`).
- Heartbeat `Lost`: activa `RunRequest::cancel` (`CancelFlag`, nuevo en `ak-drivers`); el arnés mata el grupo de procesos y la corrida termina `Failed(Cancelled)`. El worker asienta el uso y **no** cierra el job: lo resuelve el reaper con quien tenga el lease.
- **Asiento siempre** (invariante 3): `ledger_drafts` → `price` → `LedgerRepository::append` después de toda corrida, también si falló, venció o se abortó, y también si no se pudo preparar (asiento en cero). Recién después se cierra el job.
- Resultado del driver → `JobOutcome`: `Completed` y `MaxTurns` → `Completed`; `Timeout`, `Cancelled`, `Spawn`, `NotLoggedIn`, `UsageLimit` y `RateLimited` → `InfraFailure` (camino de lease vencido: job de vuelta a la cola con `jobs.attempts + 1`, sin verificadores ni intento del issue); `Api`, `Execution`, `CorruptOutput` y `MissingResult` → `Failed` (pasa por verificación y cuenta intento). Tras una `InfraFailure` el worker no vuelve a tomar trabajo en la misma vuelta.
- Directiva `Pause{SubscriptionQuota}`: el rol queda en pausa **en memoria** hasta `resets_at` (sin `resets_at`, hasta reiniciar el worker) y se agrega el evento `role.paused` con rol, motivo, `resets_at`, corrida y la notificación. No hay tabla nueva; con varios workers cada uno aprende la pausa al chocar con la cuota. **Provisional** hasta E5-S2/E7-S3 (pausa persistida y canal).
- Perfil: se usa el primero del rol. **Provisional** hasta el ruteo de perfiles.
- L0 (`l0_l1.txt`): plantilla con nombre y herramientas del rol, sin datos de la corrida (invariante 4; un test compara los bytes entre corridas). Tarea por stdin: título + cuerpo del issue. Settings `{}` (los hooks de RTK y del PEP llegan con E3). **Provisional** hasta E10.
- Entorno del agente: `PATH`, `HOME` y los nombres de `AK_AGENT_ENV`, que también se suman a la lista blanca del proveedor (los prefijos bloqueados siguen bloqueados).

**Verificador mínimo (provisional, E8 lo reemplaza).** Si la corrida falló, no pasa. Si hay comando, corre `sh -c` en el directorio de la corrida, con entorno limpio (`PATH`, `HOME`), grupo de procesos propio y tope `AK_VERIFY_TIMEOUT_SECS`; exit 0 es pass. El comando del issue manda sobre el del rol (`verify_command`). Sin comando, pasa solo `Completed` (`MaxTurns` queda sin verificar y falla). Pass → `verification_passed`; si no → `verification_failed` (el repositorio impone `max_attempts`).

**Dónde vive el comando del issue.** En el `payload.verify_cmd` del evento de origen (`issue.requested`), no en una columna: no hace falta migración y el evento es la fuente de verdad del pedido.

**Roles.** `RoleFile` suma dos campos opcionales: `run_timeout_secs` (> 0) y `verify_command`. El worker carga `AK_ROLES_DIR/*.toml` (nunca `*.example`), verifica el login de cada perfil y no arranca sin roles. `roles/` sigue sin roles reales; `roles/demo.toml.example` documenta el formato, PENDIENTE DE REVISIÓN HUMANA.

**`akctl`** (`crates/cli`, binario `akctl`, usuario de la aplicación). `issue create` agrega `issue.requested` (`source = internal`) y crea el issue `open` con ese evento en una transacción: es accionable por `issue_is_actionable`. `status [--json]`: issues por estado, últimos issues y corridas, totales del ledger (asientos, tokens ponderados, `unpriced`, costo). Tenant `AK_TENANT_ID`, por defecto `TenantId::INTERNAL`. La API HTTP (E9-S1) queda fuera y reemplaza a `akctl` como frontera.

## Consecuencias
- `just demo` corre el circuito completo con el `claude` falso. La primera corrida real exige definir `AK_CLAUDE_BIN` a mano y roles reales revisados.
- El worker depende de `ak-scheduler` (plano de control); la dirección inversa sigue prohibida por `lint-arch`.
- Riesgo aceptado: sin sandbox (E3) la CLI corre con el `HOME` del worker, así que ve sus skills y plugins; el `cwd` propio no es una frontera de seguridad.
- La pausa en memoria se pierde al reiniciar: el primer job del rol vuelve a chocar con la cuota (una corrida, con asiento) y se pausa otra vez.
