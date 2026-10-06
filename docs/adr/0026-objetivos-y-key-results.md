# ADR-0026 · Objetivos y key results: definición humana, medición en código

Estado: aceptada · Fecha: 2026-10-07

## Contexto
E8-S3 pide que cada agente trabaje contra algo medible y que el progreso lo calcule código: tablas `objectives` y `key_results`, fuentes de métrica (verificador, Prometheus, forja), recomputación tras cada corrida y cada hora, estancamiento (sin progreso en K corridas o T días) con `objective.stalled` y notificación, y cierre automático cuando todos los KR se cumplen. La forja todavía no tiene conector (E1-S2) ni credenciales efímeras (E3). La lógica de despertar (`issue_is_actionable`) la cambia otra rama en paralelo, y el rol de operador humano en la base (`agentkernel_operator`) también.

## Decisión

**Quién hace qué.**
- Definir un objetivo, agregarle KR y cerrarlo es una decisión humana. Van por `create_objective`, `add_key_result` y `close_objective` (SECURITY DEFINER, `search_path` fijo) que **no se conceden a `agentkernel_app`** (L-077) sino solo al rol `agentkernel_operator` (NOLOGIN, creado de forma idempotente porque la rama de presupuestos crea el mismo): un agente comprometido no puede fijarse sus propios objetivos ni darlos por cerrados. Cada una deja su evento con el humano (`objective.created`, `key_result.added`, `objective.closed`).
- Medir es del plano de control (código, sin LLM). La aplicación tiene SELECT y UPDATE solo de columnas de medición (`current`, `met`, `measured_at`, `last_error`) y de progreso (`status`, `runs_without_progress`, `last_progress_at`, `stalled_at`, `ended_at`).
- El server usa una conexión de operador opcional (`AK_OPERATOR_DATABASE_URL`, un usuario LOGIN miembro de `agentkernel_operator` que aprovisiona la infraestructura; `ApiState::operator`). Sin ella, `POST /v1/objectives`, `.../key_results` y `.../close` responden 503. `akctl objective ...` va por la API como el resto de `akctl` (ADR-0024). En los tests, el dueño hace de operador.
- **Qué es "humano" hoy (QA D6):** el dueño de una key con scope `operate`. Es la misma frontera que crear issues o reabrir; definir objetivos es candidato a un scope propio (p. ej. `plan`) si hace falta separar quién define metas de quién opera el día a día. Queda como decisión pendiente, sin cambio de contrato hasta entonces.

**Guardas en la base (L-067).** Trigger BEFORE INSERT OR UPDATE en las dos tablas:
- Un objetivo nace `active`, sin contadores ni estancamiento; un KR nace sin medición, en un objetivo activo del mismo tenant.
- La definición es inmutable; un objetivo `done` o `closed` no cambia más (ni sus KR).
- `done` exige al menos un KR y todos `met`; `closed` solo del lado del dueño (la función humana).
- `met` lo calcula el código; un CHECK verifica que coincida con `current`, `comparator` y `target` (y que nada sea NaN o infinito).
- `last_progress_at` no retrocede; `runs_without_progress` solo vuelve a 0 y `stalled_at` solo se limpia junto con progreso (avance de `last_progress_at`).
- Ninguna fecha va al futuro (QA D1): `last_progress_at`, `stalled_at`, `ended_at` y `measured_at` ≤ `clock_timestamp()` + 5 s. Si la app pudiera adelantar `last_progress_at`, reiniciaría el estancamiento o, con `measured_at`, congelaría el objetivo (no retroceden).
- `issues.objective_id` tiene FK y un trigger BEFORE INSERT: el objetivo debe existir, ser del tenant y estar activo. La aplicación no tiene UPDATE de esa columna: el vínculo se fija al crear el issue (`POST /v1/issues` con `objective_id`, `akctl issue create --objective`).

**Modelo.** KR = `metric` (nombre), `comparator` (`<`, `<=`, `>`, `>=`, `==`), `target`, `source`, `query` (específica de la fuente), `current`, `met`. Estados del objetivo: `active → done` (todos los KR) y `active → closed` (humano); ambos terminales (`ak-domain::ObjectiveStatus`).

**Fuentes.**
- `verifier`: métricas locales sobre los issues vinculados, que solo llegan a `done` si pasaron la verificación: `issues_done` y `issues_done_pct`.
- `prometheus`: consulta instantánea `GET <AK_PROMETHEUS_URL>/api/v1/query` (reqwest sin TLS). Exige un escalar o un vector de exactamente una serie, finito. Endurecido (QA D2..D4): sin seguir redirecciones (un 3xx es error: la URL configurada es la única a la que se habla), cuerpo de hasta 1 MiB (se corta al leer, también sin `Content-Length`) y timeout de 10 s con el error que dice "timeout".
- `forge`: adapter que siempre devuelve un error claro hasta que existan el conector y las credenciales del broker.
- Un error de fuente queda en `key_results.last_error`; el último valor no cambia y su `met` cuenta como estaba.

**Recomputación** (`ak_scheduler::objectives::ObjectiveTracker`). Las fuentes remotas se consultan fuera de la transacción; adentro, `objectives FOR UPDATE` serializa recomputaciones del mismo objetivo (orden de locks: objetivo → KR → contador `event_seq`). La decisión es pura en `ak-domain` (`decide_objective`):
- Progreso = algún KR se acercó al objetivo en la dirección del comparador. La primera medición es línea de base, no progreso.
- Solo las recomputaciones por corrida (`RecomputeTrigger::Run`) suman a `runs_without_progress`; la periódica (cada `AK_OBJECTIVES_RECOMPUTE_SECS`, 3600 por defecto, en el loop del worker) y la manual (`akctl objective recompute`) solo miden y evalúan el plazo en días.
- Estancado si `runs_without_progress >= stall_after_runs` (5 por defecto) o pasaron `stall_after_days` (7) desde `last_progress_at`: se emite `objective.stalled` una vez (con `notification { kind, text }`, como `role.paused`) y se fija `stalled_at` hasta el próximo progreso.
- Todos los KR cumplidos: `status = done`, `objective.done`.
- Cada cambio de valor de un KR emite `key_result.changed` (objetivo, KR, anterior, actual, `met`, disparador).

**Eventos y wakes (ADR-0003).** Ninguno de estos eventos se asocia a un issue: no crean jobs ni corridas (criterio "no se crea ninguna corrida adicional"). Que un KR cambiado o un estancamiento despierten trabajo queda para la integración con el nuevo `issue_is_actionable` y para la replanificación de E8-S4, que consumirá `key_result.changed` y `objective.stalled`. El `correlation_id` de los eventos del objetivo es su id.

## Consecuencias
- **Deuda (QA D3):** la recomputación es en serie dentro de la vuelta del worker. Con N objetivos y un Prometheus lento, la pasada horaria puede tardar N × 10 s por KR y retrasar el checkout de esa vuelta. Cuando el server tenga su loop, se muda allá y se paraleliza con un tope de concurrencia.
- El worker recomputa tras cada corrida de un issue vinculado y cada hora; un error de medición se registra y no corta la vuelta ni toca el asiento del ledger. Cuando el server tenga su loop (ADR-0018), la pasada periódica se muda allá.
- Riesgo residual aceptado: la aplicación escribe mediciones, así que un plano de control comprometido podría fabricar valores y cerrar un objetivo como `done` (la base solo verifica coherencia). Igual que el residual de ADR-0003: el escritor es la app, no el agente.
- `==` compara floats exactos: pensado para conteos.
- Prometheus por https necesita la feature de rustls de reqwest.
