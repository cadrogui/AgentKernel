# ADR-0041 · Agrupación de wakes por TTL de rol

Estado: aceptada · Fecha: 2026-10-15 · Historia: E2-S6 · Implementa ADR-0005

## Contexto
ADR-0005 fija que la unidad de cache es el rol y que el trabajo no urgente espera para salir en ráfaga con el rol caliente. El checkout ya tiene un predicado único de despacho (`job_dispatchable`, ADR-0031), coalescing con `not_before` (ADR-0020) y la corrida registra `l0_hash` (ADR-0025).

## Decisión
- **Política por rol** en `role_cache_policies` (`ttl_policy` `5m`/`1h`/`auto`, `batch_window_secs` ≤ 3600, `batch_min` 1..1000). La fuente es la configuración del worker (`AK_ROLE_TTL_POLICY="dev=1h,sre=auto"`, `AK_TTL_BATCH_WINDOW_SECS` 600, `AK_TTL_BATCH_MIN` 3 → `SchedulerConfig::cache_by_role`); `Scheduler::publish_cache_policies` la reemplaza entera al arrancar. **Un rol sin política no se agrupa** (comportamiento previo): la agrupación es opt-in.
- **EWMA** de la separación entre wakes en `role_wake_stats`, mantenida por un trigger `AFTER INSERT ON runs` (SECURITY DEFINER; la app solo lee). Alfa 0,3. Separaciones < 60 s (corridas de una misma ráfaga) o negativas no cuentan: si no, ráfagas cada 3 h darían una media de segundos y `auto` pagaría la escritura a 2× sin que el cache sobreviva.
- **Strategy** `role_cache_ttl_secs(rol)`: `5m` → 300, `1h` → 3600, `auto` (y sin política) → 3600 si la EWMA < 60 min, si no (o sin media) 300. `Scheduler::cache_ttl` la expone como `CacheTtl`.
- **Rol caliente** (`role_cache_warm`): tiene un job `leased` (ráfaga en curso) o una corrida con `l0_hash` en curso o terminada hace menos que el TTL **que llegó al modelo** (un asiento del ledger con prompt > 0). Una corrida sin `l0_hash` no escribió el cache, y tampoco una que compiló y falló antes del modelo (sandbox, presupuesto): `l0_hash` se fija al compilar, antes de mandar nada (H26, L-770, migración 20261020190200; el mismo criterio que la corrida anterior del diagnóstico de ADR-0064). Una corrida en curso todavía no tiene asientos: la cubre el job `leased`.
- **Urgente** (`job_urgent`): severidad alta o crítica, o mención humana (incluye el pedido de un operador, `issue.requested`). Rompe la agrupación siempre.
- **Retención** (`job_batch_released`, dentro de `job_dispatchable`): un job sale si su rol no tiene política, es urgente, el rol está caliente, pasaron `batch_window_secs` desde que está listo (`GREATEST(created_at, not_before)`, igual que el aging) o hay `batch_min` jobs listos del rol. Al salir el primero de la ráfaga, el job `leased` calienta el rol y el resto sale detrás (con los bulkheads).
- Reloj: todo se evalúa con el `p_now` del checkout (`Clock::Manual` en tests).

## Invariante 2
Un job retenido sigue `queued`, sin corrida: no es un wake. Su issue no es accionable (ya tiene job en cola), así que no se crea otro. Su lease posterior tiene el motivo del job, así que no cuenta en `wakes_idle_total`. Los tests lo verifican.

## Consecuencias
- Criterios en `crates/scheduler/tests/ttl_batching.rs`, como la app y con reloj manual.
- Política y EWMA son por rol, para todos los tenants (el prefijo L0 es idéntico por rol).
- Todos los workers deberían publicar la misma política: el último que arranca la reemplaza (como los bulkheads).

## Correcciones de QA (2026-10-15)
- **D1.** `publish_cache_policies` toma `pg_advisory_xact_lock` antes del DELETE + INSERT: dos workers que arrancan a la vez ya no chocan con `duplicate key` (test `concurrent_publications_do_not_collide`).
- **D2.** Un worker sin `AK_ROLE_TTL_POLICY` no publica: no borra las políticas de los demás. Si la configurada difiere de la vigente, el worker avisa (`warn`) y la reemplaza.
- La ráfaga arranca en paralelo hasta el tope del rol: varias corridas pueden escribir el prefijo a la vez antes de que exista. Serializar la primera queda pendiente si se mide.
- El TTL del cache no se transmite al arnés CLI (ADR-0005: ahí solo ayuda la agrupación).
- Orden de locks: el trigger toma la fila de `role_wake_stats` después de la de `runs`.
