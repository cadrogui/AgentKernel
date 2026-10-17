# ADR-0056 · Métricas de eficiencia por rol y digest diario

Estado: propuesta · Fecha: 2026-10-17 · Historia: E5-S4 · Extiende ADR-0010 (tokens ponderados), ADR-0022, ADR-0029 y ADR-0044

## Contexto
E5-S4 pide ver cada día si el ahorro es real: `weighted_tokens_per_delivered_issue{role}`, `cache_hit_ratio{role}`, `wakes_idle_total`, `rtk_bytes_saved_total` y `runs_without_progress{role}`, en `akctl stats` y en un digest diario a Slack hecho con una plantilla, sin LLM.

Las métricas Prometheus del mismo nombre ya existían (ADR-0017), pero son contadores del proceso: se pierden al reiniciar, cada proceso tiene los suyos y no saben de ventanas. `GET /v1/stats` ya daba el total ponderado por issue entregado del tenant, sin rol.

## Decisión

1. **Modelo de lectura en SQL, sin materializar.** La función `role_efficiency(tenant, since, until)` (migración `20261018000000`, `STABLE`, sin `SECURITY DEFINER`, concedida a la app) devuelve por rol, en la ventana `[since, until)`:
   - del ledger (`recorded_at`): `weighted_tokens`, `prompt_tokens` (entrada + escritura + lectura de cache), `cache_read_tokens` y `rtk_bytes_saved`;
   - de `issues`: `delivered_issues`, con el criterio que ya usaba `stats` (issue `done` cuya última corrida terminó en la ventana; con `since` nulo, todos los `done`);
   - de `runs` (`started_at`): `runs` y `wakes_idle`; de `runs` (`ended_at`): `runs_without_progress` (`progressed = false`).

   Se calcula al leer: nunca está vieja ni pide una tarea de refresco. El patrón CQRS del backlog se cumple con una vista parametrizada; si el dashboard de E16 la hace lenta, se materializa por día (las columnas son sumables y el ratio se recalcula de numerador y denominador).
2. **Wake ocioso en los datos.** `wakes_idle` cuenta las corridas cuyo job no tenía motivo: sin `requeue_reason`, sin `trigger_seq > handled_seq_before` y sin filas de `issue_events` con ese `job_id`. Es el espejo SQL de `Job::has_actionable_reason`, que decide la métrica `wakes_idle_total` en el checkout. Los tests de `crates/scheduler/tests/idle.rs` comparan la cifra SQL con la métrica en cada escenario (0 en los normales, 1 en el job sin motivo, iguales con reentradas). Diferencia conocida: si un job vencido se vuelve a arrendar después de cubrir eventos nuevos, la primera corrida deja de verse ociosa en SQL. Es un caso que exige un job sin motivo, que ya es un bug.
3. **Derivados puros en `ak-ledger`.** `ak_ledger::efficiency`: por issue = división entera (`None` sin entregas, igual que antes) y ratio de cache = lectura sobre todo el prompt, la misma fórmula que el decorador de telemetría. `GET /v1/stats` suma `cache_hit_ratio`, `wakes_idle_total`, `rtk_bytes_saved_total`, `runs_without_progress` y `by_role[]` sin cambiar los campos existentes. `Stats` deja de derivar `Eq` porque lleva `f64`. `akctl stats` muestra el total y una línea por rol.
4. **Digest diario = evento `efficiency.daily`.** `Scheduler::emit_efficiency_digest` toma el último día UTC **cerrado** según su reloj y emite un evento interno por tenant con actividad ese día (asientos o corridas). El payload es `ak_ledger::efficiency::DailyDigest`: el día, el total, hasta 20 roles (los de más tokens primero) y `other_roles`. Es idempotente por `(tenant, día)` (`dedupe_key = efficiency.daily:<día>`): dos servers o dos ticks emiten uno. `ak-server serve` lo llama cada `AK_EFFICIENCY_DIGEST_TICK_SECS` (900); `AK_EFFICIENCY_DIGEST=off` lo apaga. Tras una caída solo cubre el día anterior; los días perdidos no se recuperan (ADR-0034 §3).
5. **Canal: el notificador común.** `ak-notify` rutea `efficiency.daily` de fuente `internal` en tiempo real (es en sí el resumen del día) y lo pinta con su plantilla. Solo lee números, la fecha y los nombres de rol, y todo pasa por `sanitize`. Slack lo manda como cualquier aviso: el título va en mrkdwn (texto nuestro) y los datos en `plain_text`. Un evento con ese kind que venga de otra fuente es un evento cualquiera: va al digest de baja prioridad con la plantilla genérica. Telegram (E7-S6) lo hereda sin cambios.
6. **Ruteo.** `efficiency.*` interno es `ignore` en `policies/routing.toml` (borrador, revisión humana) y en la tabla de referencia: no es trabajo y no despierta a nadie.

## Consecuencias
- `akctl stats --period day` es el día **en curso** hasta ahora; el digest es el día **anterior** completo. Las dos cifras del mismo día coinciden solo al cerrarse el día. No es un bug.
- "Issue entregado" sigue siendo `done`. `docs/evals/README.md` lo define como PR mergeado con CI en verde y sin revert en 48 h. Con el merge autónomo (ADR-0052), `done` ya exige el webhook del merge para los roles con `[merge]`, pero el revert en 48 h no se mira todavía. Cuando exista (E8/E13), la función cambia en una migración nueva y el digest la toma sin cambios.
- Mandar el digest no gasta tokens: la emisión es SQL y la plantilla es Rust. El test del adaptador lo prueba de punta a punta con el Slack falso (el ledger no cambia y ningún asiento es del canal).
- Atribución por rol: los tokens van por `ledger_entries.role` (el trigger lo ata a la corrida) y las entregas por `issues.role`. Si un issue cambiara de rol entre corridas, el cociente por rol mezclaría los dos; hoy el rol del issue es fijo.
- Los totales del ledger de `stats` y `by_role` usan el mismo `until` (el `now()` de la primera consulta), así que la suma por rol coincide con el total aunque entre un asiento en medio.
- Costo del tick: cada pasada (96 por día con el valor por defecto) recorre `ledger_entries` y `runs` del día sin índice por fecha sola y llama a `role_efficiency` por tenant aunque el digest ya exista (el dedupe lo descarta). Con el volumen actual no importa. Si crece, se agrega una guarda previa (`EXISTS` sobre `dedupe_key`) o un índice por `recorded_at`/`started_at`.
- `wakes_idle_total` de Prometheus sigue existiendo y vale por proceso; la cifra durable es la de la base.
