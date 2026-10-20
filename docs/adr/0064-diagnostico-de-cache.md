# ADR-0064 · Diagnóstico de cache por corrida y alerta por rol

Estado: propuesta · Fecha: 2026-10-20 · Historia: E10-S4 · Extiende ADR-0025, ADR-0041, ADR-0051 y ADR-0056

## Contexto
E10-S4 pide saber en qué byte se rompió el prefijo cuando el cache deja de pegar y avisar cuando `cache_hit_ratio{role}` baja del umbral del rol. Hasta acá había piezas sueltas: `runs.l0_hash` (ADR-0025), la política de TTL y el rol caliente (ADR-0041), `runs.wake_mode`/`wake_reason` (ADR-0051) y el ratio por rol en `role_efficiency` (ADR-0056). Nadie las juntaba ni guardaba los bytes del prefijo: con solo el hash se sabe que cambió, no dónde.

## Decisión

1. **Instantánea del prefijo, deduplicada por hash.** El prefijo es el system prompt que el worker entrega (`input/l0_l1.txt`: L0, separador, L1 y `\n`). `CompiledPrompt::prefix()` (`ak-context`) lo devuelve con su SHA-256 y los rangos de bytes de cada sección (`ak_domain::PrefixSpan`: capa, id de sección, `[start, end)`); el texto es el mismo que `RenderedPrompt::system_prompt()` con cualquier estrategia de breakpoints (test). `CompiledLayer` guarda los rangos de sus secciones (`#[serde(skip)]`, no cambia `context.json`). El worker, al compilar, inserta la instantánea en `context_prefixes` (clave `(tenant, hash)`, `ON CONFLICT DO NOTHING`: una fila por rol × proyecto, no por corrida) y registra `runs.prefix_hash` (formato hex, escritura única, como `l0_hash`). No se lee nunca el spool de otra corrida: es local y puede no estar. L0 no tiene datos de terceros (invariante 4) y L1 solo los campos que pasan `is_safe_project_field`; la fila es del tenant y la API la lee por tenant. Tope: 256 KiB de texto y 512 rangos (CHECK).
2. **Diff local hasta el primer byte distinto** (`ak_domain::first_divergence`, puro): offset del primer byte distinto (o el largo del más corto si uno es prefijo del otro) y la sección que lo contiene en el prefijo nuevo; si cae en un separador, la sección siguiente; si el nuevo es más corto, la del viejo.
3. **Deriva dentro de un worker.** `ContextError::L0Drift` lleva `offset` y `section` (diff de la L0 fijada contra la recompilada, ambas en memoria). El worker la registra en `runs.l0_drift` (jsonb, escritura única) además de fallar la corrida como antes (`context_error`).
4. **Diagnóstico = SQL de hechos + decisión pura.** `ak_store::cache::run_facts` junta, para una corrida del tenant: su fila (`l0_hash`, `prefix_hash`, `l0_drift`, perfil, `wake_mode`/`wake_reason`, inicio), los asientos del ledger (entrada, escritura y lectura de cache), la huella del plan de herramientas (`runs.tools_fingerprint`, escritura única, H28), la corrida anterior del **mismo rol y tenant** que registró `prefix_hash` y empezó antes (perfil, hashes, huella, fin), el TTL del rol (`role_cache_ttl_secs`, ADR-0041) y las dos instantáneas si los hashes difieren. `ak_ledger::cache::diagnose` (sin base, sin reloj) devuelve el ratio (la fórmula de ADR-0056) y los motivos, en este orden:

   | Motivo | Cuándo |
   |---|---|
   | `not_measured` | sin asientos o prompt 0 ("no medido" no es "cero", L-482) |
   | `l0_drift` | la compilación detectó deriva (offset y sección) |
   | `role_cold` | no hay corrida anterior del rol con prefijo que haya llegado al modelo (un asiento con prompt > 0): nadie lo escribió |
   | `ttl_expired` | la anterior terminó hace más que el TTL del rol (`gap_secs`, `ttl_secs`) |
   | `tools_changed` | otra huella del plan de herramientas que la anterior (`runs.tools_fingerprint`, ADR-0066; H28): cambió `loaded`, `subset` o la capacidad de búsqueda del perfil. Las definiciones van antes del system prompt en el prefijo cacheado y no están en el texto de `context_prefixes`, así que se comparan aparte. Una anterior sin huella (previa a la migración) no se compara |
   | `l0_changed` | otro `l0_hash` que la anterior (offset, capa y sección si están las dos instantáneas) |
   | `prefix_changed` | mismo L0, otro prefijo: cambió L1 (otro proyecto) |
   | `profile_changed` | la anterior usó otro perfil: el cache no viaja |
   | `new_session` | `wake_mode = fresh`: la conversación no se reanudó (motivo de ADR-0051) |

   Ningún motivo es decisión de una sola fuente: la función los lista todos. Sin motivos, el prefijo debería haber pegado; si no pegó, la causa está del lado del arnés (la CLI inyecta bytes propios, L-002) y no se ve con estos datos.
5. **Exposición.** `GET /v1/runs/{id}/cache` (scope `read`; 404 si es de otro tenant) y `akctl cache <run_id> [--json]`.
6. **Alerta `cache.degraded`.** Umbral del rol en `[context] cache_hit_threshold_pct` (entero 0..=100; `RoleContext::cache_hit_threshold_pct`, que ningún proveedor de L0 lee: el golden no cambia). Sin umbral no hay alerta (opt-in, como la política de TTL). Tras cada corrida, el worker llama a `Scheduler::check_cache_degradation(tenant, rol, umbral)`: toma las últimas 10 corridas **medidas** del `(tenant, rol)` por `started_at`; si las 3 o más más recientes están bajo el umbral, emite `cache.degraded` interno con `dedupe_key = cache.degraded:<rol>:<primera corrida de la racha>`. Una racha emite un solo evento aunque siga creciendo, y si una evaluación se perdió la siguiente lo recupera. Tope duro (ADR-0034 §7): una racha de 10 o más ya no se evalúa (si las 7 evaluaciones anteriores fallaron, se pierde). El payload lleva rol, umbral, las corridas de la ventana con su ratio y el diagnóstico de la más reciente. `cache.*` interno es `ignore` en las tablas de ruteo (no es trabajo) y el notificador lo manda al digest con título propio.
7. **Diagnóstico de cache de la API de Anthropic.** No aplica: el único perfil es la CLI, que no lo expone, y las reglas prohíben invocar el modelo real. Cuando exista el loop propio (E11-S1), el driver lo traduce a un motivo más; el punto de extensión es `RunCacheFacts`.

## Consecuencias
- Corridas anteriores a la migración no tienen `prefix_hash`: no cuentan como "anterior" y su diagnóstico es parcial.
- La unidad del diagnóstico es `(tenant, rol)`; el cache real es por rol para todos los tenants (ADR-0041). Una corrida de otro tenant que calentó el rol no se ve: el diagnóstico puede decir `role_cold` o `ttl_expired` de más. Se acepta para no mostrar el prefijo (L1) de otro tenant.
- `new_session` aparece en casi toda corrida que no reanuda: es informativo y va último.
- `context_prefixes` crece con rol × proyecto × versión de L0, no con las corridas. No hay retención todavía.
