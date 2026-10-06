# ADR-0030 · Decoradores del puerto de ejecución

Estado: aceptada · Fecha: 2026-10-07 · Historia: E4-S3

## Contexto
ADR-0006 fijó que lo transversal de una corrida vive en decoradores sobre `ExecutionPort` y no dentro de cada arnés. Con el esqueleto vertical (ADR-0018) el asiento en el ledger, la redacción final y los logs de la corrida quedaron en el loop del worker, y no había guarda de presupuesto ni política de reintento. E4-S3 pide tres cosas comprobables: que un perfil sin medición no compile, que una corrida que cruza el presupuesto duro termine `aborted_budget` con handoff y sin empezar otro turno, y que un 529 a mitad de corrida termine con handoff y se reintente en un wake nuevo, sin cambiar de proveedor a mitad de corrida. En paralelo, E5-S2 agrega presupuestos en el scheduler y E3-S3/E3-S5 tocan el arnés y el worker.

## Decisión

**Pila fija** (`ak_drivers::ExecutionStack`, de afuera hacia adentro):

1. `MeteringDecorator`: medición. Es el único que produce `MeteredRun`, el tipo que consume el worker. Captura el pánico de las capas de abajo (`catch_unwind`): mata el sandbox con el `Launcher` (se interpone en `on_spawn` para saber qué matar, sin dejar de avisarle al worker) y recién después lee `stream.jsonl` del spool, así nada sigue escribiendo ni gastando; la corrida pasa a `Failed(DriverPanic)` con ese uso, o en cero. Convierte el uso en borradores (`ledger_drafts`) y los entrega a un `LedgerSink`. También asienta una corrida que no llegó a lanzarse (`record_unlaunched`).
2. `TelemetryDecorator`: span `run` (`run_id`, rol, perfil, proveedor, modelo), log del resultado, aviso si la suma por turno no cuadra con el total de la CLI y el gauge `cache_hit_ratio{role}`.
3. `BudgetGuardDecorator`: chequeo previo y guarda por turno.
4. `RetryDecorator`: clasifica fallas transitorias del proveedor.
5. `RedactionDecorator`: redacta con el entorno del pedido todo texto del resultado (motivo, ids, modelos, handoff). El arnés sigue redactando en origen (stderr, spool, extractos); esta capa es la última red antes de que algo salga del puerto.

El orden es el del backlog (medición → presupuesto → reintento) con telemetría debajo de la medición, para que el span cubra el trabajo del puerto, y la redacción arriba del perfil, para que nada de lo que ven las capas superiores (logs, handoff, asiento) tenga texto sin redactar.

**El tipo exige la medición.** `ExecutionStack::new` pide un `Arc<dyn LedgerSink>`: no hay pila sin sumidero. `MeteredRun` tiene campos privados y solo lo construye `MeteringDecorator`, y el worker solo acepta `MeteredRun`. Un `Profile` suelto sigue implementando `ExecutionPort` (lo usan los tests del arnés), pero su `RunResult` no entra al worker. Lo prueban dos doctests `compile_fail` en `ak-drivers` (`cargo test --doc -p ak-drivers`, incluido en `just test`).

**Asiento.** El `LedgerSink` del worker (`ak_worker::WorkerLedgerSink`) hace lo que hacía el loop: `usage.json` en el spool y después `append_run_once` con reintentos, ahora dentro del hilo del driver (con `Handle::block_on`), así el heartbeat sigue vivo hasta asentar. La recuperación desde el spool no cambia (ADR-0018): sigue siendo la segunda red. Prueba de mutación: con la feature `mutation-testing` (solo tests; un build release con la feature no compila), `Worker::remove_metering_for_mutation_test` saca la medición de la pila y el test `crates/ak-worker/tests/mutation.rs` comprueba que el chequeo del e2e falla.

**Presupuesto.** `BudgetGate::remaining(scope) -> Option<u64>` da los tokens ponderados que quedan antes del límite duro (`None`: sin límite). Hoy el worker usa el Null Object `Unlimited`; E5-S2 implementa el trait con sus `budgets` (el más restrictivo de tenant, objetivo, rol y procedimiento) y lo inyecta con `Worker::set_budget_gate`. Chequeo previo: con `Some(0)` la corrida no se lanza. Durante la corrida, el arnés avisa cada turno cerrado por `RunRequest::on_turn` (un turno cierra con el `tool_result` siguiente, un mensaje nuevo o el `result`). La guarda pondera los turnos con la tabla de precios y, si el uso alcanza lo que quedaba, activa una `CancelFlag` hija (no la del worker, que significa "lease perdido"): el arnés mata el sandbox antes de que empiece otro turno. El resultado pasa a `RunOutcome::AbortedBudget` con handoff, y el worker cierra con `JobOutcome::AbortedBudget` (job `cancelled`, issue `paused`, corrida `aborted_budget`).

**Reintento.** Nunca dentro de la corrida: el decorador no vuelve a llamar al perfil. Un `Api` con código `overloaded` (529) o `server_error` (5xx) es transitorio: el resultado lleva `RetryPlan` y handoff, y el worker cierra con `JobOutcome::ProviderUnavailable { retry_after }`, que sigue el camino de `InfraFailure` (job de vuelta a la cola con `attempts + 1`, sin verificadores; el reintento es un wake nuevo, con un `run` nuevo) y además fija `jobs.not_before`:
- **Backoff** (`RetryPlan::backoff`): 30 s, 2 min, 8 min, ... (×4 por intento, `jobs.attempts` del lease) con tope de 15 min, más hasta un 20 % de jitter, y nunca antes del `retry-after` del proveedor (`RetryPlan::retry_after_secs`; la CLI de Claude Code no lo expone hoy, así que viene vacío). Sin backoff, QA vio los cuatro intentos gastados en menos de un segundo.
- **Intentos agotados:** el issue queda `blocked` con `block_reason = provider_unavailable` (migración `20261007200000`) y `job.failed` lleva `reason = provider_unavailable`, distinto de `lease_exhausted` (worker o sandbox caídos).
- **Cuántas corridas:** es la semántica de ADR-0014, no un off-by-one: `jobs.attempts` cuenta leases vencidos y el lease que vence con `attempts == max_attempts` agota el job, así que hay `max_attempts` reintentos además de la primera corrida (con `max_attempts = 3`, cuatro corridas).
- **Perfil del wake siguiente:** el plan nombra el `fallback_profile` del rol si está declarado; **sin `fallback_profile`, el reintento usa el mismo perfil**. La fábrica rechaza un `fallback_profile` igual al perfil principal (el primero) o que no sea uno de los perfiles del rol. El worker guarda el handoff en `runs.handoff` y el perfil usado en `runs.profile`; al tomar el job siguiente del issue usa el perfil del plan de la última corrida, y la recuperación valoriza con el perfil de `runs.profile`.

**Handoff mínimo** (`ak_drivers::Handoff`, `ARCHITECTURE.md §8.4`). Las capas que cortan la corrida escriben uno determinista: `run_id`, `blockers` con el motivo, `next_step`, `budget_used` (tokens ponderados de la corrida) y el plan de reintento. `issue_id` lo completa el worker. Extraer del transcript `done`, `pending`, `decisions` y `files_touched`, y generarlo en toda corrida, es E4-S4.

## Consecuencias
- El loop del worker ya no arma asientos ni redacta: solo prepara el pedido, construye la pila y actúa sobre el `MeteredRun`. Un arnés nuevo (E11-S1, E19-S1) hereda medición, guarda, reintento y redacción sin escribir nada.
- Cambio mínimo en el arnés CLI: `StreamParser::feed` devuelve el turno que cerró y el lector de stdout lo manda por `on_turn`. `RunRequest` suma `on_turn`; `RunResult` suma `handoff` y `retry`; `RunOutcome` suma `AbortedBudget`; `FailureKind` suma `DriverPanic`; `CancelFlag` suma `child()`.
- La guarda corta "al terminar el turno en curso": el turno ya facturado se asienta completo. Si la CLI lanza la llamada siguiente en el mismo instante en que emite el `tool_result`, esa llamada puede alcanzar a empezar antes del kill (20 ms de sondeo). Riesgo aceptado; el exceso queda en el asiento.
- Una 529 cuenta un intento del job (`attempts + 1`, como toda falla de infraestructura): una sobrecarga larga termina en `blocked` por intentos agotados, no en un bucle.
- `Unlimited` deja la guarda inerte hasta E5-S2: el integrador solo implementa `BudgetGate` y llama a `set_budget_gate` (o lo construye en `Worker::new`).
- `just test` corre además `cargo test --doc -p ak-drivers` y el test de mutación con su feature.
