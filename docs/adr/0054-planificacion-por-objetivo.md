# ADR-0054 · Planificación por objetivo: decide el código, propone el planner

Estado: aceptada · Fecha: 2026-10-17

## Contexto
E8-S4 pide convertir un objetivo (ADR-0026) en issues con criterios de aceptación una sola vez, no en cada wake: un rol `planner` con salida estructurada validada por schema, tope de issues por objetivo, replanificación solo ante `objective.stalled`, cambio de KR o cierre de todos los issues sin cumplir los KR, y tokens atribuidos al objetivo. Es la primera capacidad que deja a un agente crear trabajo futuro, así que aplica la regla de topes duros de ADR-0034 §7. El plano de control no llama modelos (invariante 1) y ningún agente despierta sin trabajo (invariante 2).

## Decisión

**Una planificación es un issue más.** Del rol `AK_PLANNING_ROLE` (sin la variable, la planificación está apagada en server y worker), vinculado al objetivo (`issues.objective_id`), con huella `plan:<objetivo>` (el índice único de huellas activas da "una planificación activa por objetivo") y `max_attempts = 2`. Pasa por la cola, el lease, el ledger y la verificación como cualquier issue. No hay estados ni máquinas nuevas, ni cambios en `append_event`, `job_dispatchable` o `issues_guard`.

**Cuándo planificar es código** (consumidor `planner` del bus, `ak_scheduler::planning`, decisión pura `ak_domain::decide_planning`). Solo eventos `internal`, con la correlación = objetivo:
- `objective.created`: la planificación inicial, una sola vez (`already_planned` después).
- `objective.stalled` (lo emite el tracker una vez por estancamiento).
- `key_result.added`: un humano cambió los KR.
- `key_result.changed` solo si el KR pasa de cumplido a no cumplido. La interpretación de "cambio de KR" es deliberadamente estrecha: el tracker emite `key_result.changed` en cada medición que cambia, y replanificar por avance sería planificación continua (fuera de alcance).
- `objective.exhausted`: lo emite el `ObjectiveTracker` al recomputar cuando el objetivo ya se planificó, no hay planificación en curso, no queda trabajo que pueda avanzar solo (cola, corrida, verificación, aprobación, pausa, evento pendiente o dependencia todavía viva) y no se cumplió. Uno por generación de plan (`dedupe_key` con la cantidad de planes). Detectarlo en el tracker y no al consumir `issue.done` evita la carrera con la recomputación que puede cerrar el objetivo.

**Topes duros (ADR-0034 §7), en código y con techo en la base:**
- Intervalo mínimo entre planificaciones del objetivo: `AK_PLANNING_MIN_INTERVAL_SECS` (3600; 60..=604800).
- Máximo de planificaciones por objetivo: `AK_PLANNING_MAX_PLANS` (5; techo 20, que la base impone numerando `objective_plans.seq`).
- Máximo de issues activos por objetivo: `AK_PLANNING_MAX_ISSUES` (10; techo 25 por plan en la base). Un plan que no entra es inválido (se reintenta con el error), nunca se recorta en silencio.
- Profundidad 1: un issue planificado no puede ser del rol del planner (validación del plan y guarda de `planned_issues`), y un issue planificado nunca es el issue de un plan (guarda de `objective_plans`).
- Disparador registrado: `planning.scheduled` lleva `trigger`, `trigger_event_id`, `trigger_kind`, `seq`, `depth = 0` y los topes; cada `issue.planned` lleva `trigger` y `depth = 1`.
- Sin cupo (el objetivo ya tiene `AK_PLANNING_MAX_ISSUES` issues activos, p. ej. `blocked`), el disparador se descarta con `no_slots`: todo plan sería inválido y se perderían dos corridas (QA).
- Un disparador descartado (`min_interval`, `max_plans`, `planning_active`, `no_slots`) no se reprograma: queda en `event_consumptions.outcome`. El estancamiento por días es el respaldo.

**Salida estructurada.** El driver deja en `RunResult::final_text` el texto final redactado y acotado a 64 KiB (`MAX_FINAL_TEXT_BYTES`). No se usa una flag de salida estructurada de la CLI: no está verificada en la versión fijada. Validación: `ak_domain::parse_plan`, un objeto `{"issues": [{title, body, acceptance[], role, risk_hint?, depends_on?}]}` (bloque cercado o de la primera `{` a la última `}`), `deny_unknown_fields`, 1..=cupo issues, textos acotados, rol cargado y distinto del planner, `risk_hint` que nunca baja de R1 (L-113), `depends_on` solo índices anteriores (acíclico por construcción), títulos únicos; un carácter de control pasa a espacio (en título, rol y criterios también el salto de línea, QA). Los criterios de aceptación van al cuerpo del issue; nunca a `verify_cmd` (el agente elegiría su propio verificador).

**Reintento y falla.** La validación es un check `plan` del veredicto (`FailReason::InvalidPlan`, `Verdict::with_check`): un fallo cuenta un intento, el issue vuelve a la cola y el `failure_summary` del veredicto entra cercado en L2 del reintento. El segundo fallo deja la planificación `failed`, el plan `failed` y emite `planning.failed` con la notificación.

**Aplicación atómica.** `Scheduler::record_planning` consume el lease de la verificación y, en la misma transacción en la que la planificación pasa a `done`: comprueba el cupo bajo el lock del objetivo (planificación → objetivo → issues nuevos → contador del log), crea los issues (huella `plan:<objetivo>:<slug del título>`: una replanificación que repite un issue activo lo reutiliza y no ocupa cupo), registra `planned_issues` con sus dependencias y emite `issue.planned` y `planning.completed`. Un issue sin dependencias recibe su `issue.planned` como trabajo pendiente; uno con dependencias espera sin evento y el consumidor `planner`, al consumir el `issue.done` de su última dependencia, lo libera con `planning.issue_ready`. Un issue que depende de uno `failed` o `blocked` no despierta nunca.

**Estado compacto.** El cuerpo de la tarea del planner lo arma código (`ak_scheduler::planning::brief`): objetivo (descripción hasta 4000 caracteres), KR con valor y `met`, hasta 30 issues vinculados con estado, cupo y roles válidos. Va a L2 cercado como dato; el schema y las reglas viven en el charter del rol (L0, igual para todas las corridas). Riesgo de Cairn (estado que crece) acotado por estos topes.

**Atribución y métricas.** Las corridas del planner se atribuyen al objetivo por run → issue → `objective_id` (el mismo camino que el alcance `objective` de los presupuestos, ADR-0022); `ak_store::planning::objective_usage` lo suma. Las planificaciones no cuentan para las métricas `verifier` del objetivo ni para su estancamiento por corridas.

**Tablas** (migración `20261017220000`): `objective_plans` (disparador, `seq`, estado `pending|planned|failed`, issues creados) y `planned_issues` (plan, posición, dependencias, `released_at`). La aplicación tiene SELECT/INSERT y UPDATE solo de las columnas de cierre; las guardas acotan techos, profundidad e inmutabilidad, y no se borra nada.

**Kinds nuevos:** `objective.exhausted`, `planning.scheduled|completed|failed|issue_ready` e `issue.planned`. Reglas `ignore` para `objective.*`, `key_result.*` y `planning.*` en las dos tablas de ruteo (`issue.*` interno ya se ignora): el router no crea trabajo con ellos.

## Consecuencias
- `policies/routing.toml` (protegido) recibe tres reglas `ignore`: borrador para revisión humana. `roles/planner.toml.example` es un borrador del rol (modelo grande, D6).
- El consumidor `planner` corre en `ak-server serve` y, provisional, en cada vuelta del worker (como el router). Como todo consumidor del bus, deja una fila de `event_consumptions` (y su `bus.consumed`) por cada evento del log, aunque lo ignore.
- Deuda: una planificación que termina `failed` por un camino que no es `record_planning` (lease vencido muchas veces, reaper de la verificación) deja el plan `pending` y sin `planning.failed`; la historia de planificación lee el estado del issue, así que no traba las siguientes.
- Deuda: un disparador descartado por el intervalo mínimo no se reprograma.
- Tras `planning.failed`, el `objective.exhausted` siguiente suele caer en `min_interval` (se emite una vez por generación de plan): el camino esperado después de dos salidas inválidas es el estancamiento por días, que vuelve a disparar.
- Una planificación en cola cuando un humano cierra el objetivo igual corre (una corrida con costo) y termina `done` sin issues (`objective_active = false` en `planning.completed`).
- `ak-server` crea planificaciones aunque ningún worker cargue el rol planner: esperan en cola sin despertar a nadie (invariante 2).
- Dependencias: un issue planificado que depende de uno `failed` queda huérfano; no ocupa cupo ni cuenta como trabajo vivo, y si una replanificación vuelve a proponerlo (misma huella) se reutiliza y despierta con `planning.issue_ready` (`reason = replanned`), ocupando cupo otra vez.
- Riesgo residual: el plan es dato del agente. La plataforma valida forma y topes, no la calidad del plan; un plan malo se ve en el progreso de los KR y termina en estancamiento o agotamiento, que vuelven a planificar dentro de los topes.
