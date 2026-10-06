# ADR-0022 · Presupuestos jerárquicos y circuit breaker decididos en SQL

Estado: aceptada · Fecha: 2026-10-07 · Historias: E5-S2, E5-S3 (y E6-S1, clasificador de riesgo)

## Contexto
El esqueleto (ADR-0018) solo tenía un tope global de corridas por día y una pausa por cuota de suscripción en memoria del worker. Faltaba un techo de gasto por alcance (tenant, objetivo, rol, procedimiento) que se note antes de llegar, y un corte para agentes que giran sin avanzar. Ambas cosas son plano de control: sin LLM, y la aplicación no puede subir sus propios límites ni levantar sus propias pausas (L-065, L-067).

## Decisión

**Presupuestos (`budgets`).**
- Una fila por `(tenant, scope_kind, scope_id, period)`: `tenant | objective | role | procedure`, `day | month` (UTC), `limit_weighted` (tokens ponderados, ADR-0010), `limit_cost_micros` opcional, `soft_pct` (80) y `hard_pct` (100).
- El consumo no se guarda: lo calcula SQL desde `ledger_entries` (`budget_spent`, `budget_level` → `ok | soft | hard`). Objetivo: por `runs → issues.objective_id`. **Procedimiento: el ledger todavía no atribuye uso a procedimientos (llega con el gateway, E11), así que hoy consume 0.**
- Varios alcances: aplica el más restrictivo. `issue_exhausted_budget(issue, now)` devuelve el primer presupuesto agotado que alcanza al issue; basta uno.
- La aplicación (`agentkernel_app`) solo tiene SELECT sobre `budgets`. Los límites los fija `set_budget(..., humano)` (SECURITY DEFINER, deja `budget.set`), que solo puede ejecutar el rol `agentkernel_operator`. `akctl budget set` entra con `AK_OPERATOR_DATABASE_URL`.
- El asiento hereda rol y tenant de su corrida y `recorded_at` es `now()` de la base (`ledger_entries_insert_guard`): no se puede esquivar un presupuesto atribuyendo uso a otro rol o a otro período.

**Despacho (`Scheduler::schedule_actionable` → `enforce_budgets`).**
1. Avisos únicos por período: `budget.soft_threshold` al cruzar `soft_pct` y `budget.exhausted` al llegar a `hard_pct`. La unicidad la da la `dedupe_key` del event log, `<kind>:<budget_id>:<inicio del período>`. Cada `budget.exhausted` nuevo suma a `breaker_trips_total`.
2. Un issue accionable alcanzado por un presupuesto agotado no recibe job: pasa a `paused` con `pause_reason = budget_hard`, sin consumir su motivo (evento o `requeue_reason`).
3. Los issues `queued` con un job ya creado también se pausan; y el checkout (`jobs::lock_next_ready_for_roles`) los excluye en SQL (`issue_exhausted_budget(i.id, now) IS NULL`) para cubrir la ventana entre pasadas. No se abre corrida, así que no hay wake ocioso.
4. Reanudación automática: `resume_budget_paused_issue` (SECURITY DEFINER) vuelve un issue `budget_hard` a `queued` solo si el SQL ve que ya no hay ningún presupuesto agotado (nuevo período o un humano subió el límite).
- **No cubierto:** cortar una corrida en curso al llegar al 100% ("handoff al cierre del turno"). Las corridas en curso terminan normalmente; la siguiente no se despacha. El camino `JobOutcome::AbortedBudget` (`leased → paused`, motivo `budget_hard`) queda listo para cuando el driver pueda cortar en un turno (E10, handoff).

**Pausa del issue con motivo.** `issues.pause_reason` (`budget_hard | no_progress | consecutive_failures`) existe si y solo si `state = paused` (CHECK). `issues_guard`: `paused → queued` solo del lado del dueño (las dos funciones SECURITY DEFINER); el motivo no cambia mientras dura la pausa (si no, la app podría convertir una pausa del breaker en una de presupuesto y reanudarla sola); `breaker_reset_at` solo lo fija el reset. `issues_insert_guard`: un issue no nace pausado ni con reset. `issues::apply` rechaza `Pause` y `Reset`; los caminos son `issues::pause`, `issues::resume_budget_paused` e `issues::reset_breaker`.

**Circuit breaker (`ak-scheduler::breaker`).** Umbrales por rol en `[breaker]` de `roles/*.toml` (`RoleBreaker` en `ak-drivers`, `BreakerConfig` en el scheduler; `0` desactiva). Valores por defecto: 3 corridas sin progreso, 3 fallos consecutivos por issue, 5 por rol, pico de 3 × p95 con ventana de 50 y mínimo 10 muestras.
- **Progreso, redefinido:** una corrida avanzó si el issue terminó su ciclo en un estado distinto del de arranque. Si la corrida deja el issue en `verifying`, `runs.progressed` queda NULL y lo fija la verificación (`runs::settle_progress`): una corrida cuya verificación devuelve el issue a `queued` no avanzó. Antes se medía al cerrar el job y toda corrida verificada contaba como progreso, así que el breaker nunca habría visto el bucle de verificaciones fallidas. `runs_without_progress{role}` sube en ese mismo punto. `runs_guard`: una corrida nace `starting` sin fin ni progreso, su identidad no cambia, su fin no cambia y el progreso se fija una sola vez.
- **Issue** (en `finish`, en la verificación y en `reap_expired`, en la misma transacción, solo si el issue quedó `queued`): las últimas N corridas posteriores al último reset sin progreso → `no_progress`; las últimas N fallidas (`failed`, `infra_failure`, `lease_expired`) → `consecutive_failures`. Pausa el issue y emite `breaker.tripped`.
- **Rol** (en `finish` y `reap_expired`): pico de tokens (`weighted` de la corrida > factor × p95 de las últimas `p95_window` corridas terminadas del rol con asiento, sin contar esta) → `token_spike`; N corridas fallidas seguidas del rol → `consecutive_failures`. Se inserta en `role_pauses` (una activa por rol y motivo, índice único) y se emite `breaker.tripped`. El checkout excluye en SQL los roles pausados (`role_is_paused`).
- **Reset humano:** `reset_issue_breaker(issue, humano)` y `reset_role_breaker(tenant, rol, humano)` (SECURITY DEFINER; exigen humano no vacío) dejan `breaker.reset` con el actor; el issue vuelve a `queued` con `requeue_reason = reset` y `breaker_reset_at = now()`. Las corridas anteriores al reset no cuentan. `akctl breaker reset (--issue <id> | --role <rol>) --actor <humano>`. Slack queda para E7.
- Cada disparo suma a `breaker_trips_total` (camino real, L-046).

**Pausas de rol persistidas (`role_pauses`).** También la de cuota de suscripción (ADR-0018 la tenía en memoria): `reason = subscription_quota`, `resets_at` = el que informa el proveedor o ahora + 1 h si no informa. Vale para todos los workers y sobrevive a reinicios. La app solo inserta (`role_pauses_insert_guard`: nace activa, `paused_at = now()`); levantar una pausa del breaker es solo por `reset_role_breaker`, y las del breaker no pueden tener `resets_at` (CHECK).

**Clasificador de riesgo (E6-S1, `ak-policy`).** Puro, sin IO: `Classifier::classify_command` (partición de shell propia: comillas, operadores, `$(...)`, envoltorios como `sudo` o `bash -c`) y `classify_terraform_plan` (JSON de `terraform show -json`). Reglas por programa en código (git, kubectl, aws, gcloud, gsutil, az, terraform, helm, docker, clientes SQL, redis, curl); las listas de datos (recursos con estado, prefijos de IAM y secretos de Terraform) en `policies/risk.toml`. Comando compuesto = la clase más severa de sus partes. Desconocido → R2 con `unknown = true`; registrar `risk.unknown` es del PEP (E6-S2/E3), porque el crate no hace IO. `policies/risk.toml` y `policies/risk_cases.toml` (≥ 50 casos) son **borradores pendientes de revisión humana**.

## Consecuencias
- La decisión de no despachar es SQL (función de la base) en el mismo `SELECT ... FOR UPDATE SKIP LOCKED` del checkout. Como cualquier subconsulta sobre otras tablas en ese `SELECT` (L-048), una corrida que asienta justo después de la lectura puede dejar pasar una corrida más: el sobregasto queda acotado a las corridas en vuelo.
- `runs.progressed` puede ser NULL en una corrida terminada (mientras el issue está en `verifying`). `Finished.progressed` es `None` en ese caso.
- Los tests que prueban otros topes (reentradas por eventos) apagan el breaker con `BreakerConfig::disabled()`: con los valores por defecto, el breaker corta antes.
- Residual aceptado: el pico de tokens se evalúa al cerrar el job; una corrida cuyo asiento llega después por la recuperación del spool (ADR-0018) no lo dispara.
- Residual aceptado: la aplicación todavía puede escribir `runs` mientras la corrida está abierta (p. ej. su `spool_ref`); el progreso y el fin, una vez fijados, no.
- `roles/demo.toml.example` todavía no documenta `[breaker]`: queda para el PR humano que toque `roles/`.
