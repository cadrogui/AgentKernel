# ADR-0059 · Failover crítico a la API: implementación (E4-S7)

Estado: aceptada · Fecha: 2026-10-19 · Implementa ADR-0035 §4

## Contexto
ADR-0035 §4 decidió el failover a la API para trabajo `critical` con la ventana de la suscripción `exhausted`, apagado por defecto. Al implementarlo aparecieron cuatro huecos:
- El proveedor `anthropic_api` no existía en la fábrica (E4-S1 lo dejó `NotImplemented`).
- La lista negra del catálogo de credenciales (ADR-0048) prohíbe `ANTHROPIC_*` como `env_var`, a propósito: una credencial de herramienta no puede cambiar de proveedor. Además, las credenciales del broker se agregan después del filtro del proveedor, así que una corrida por suscripción que recibiera la clave facturaría por token.
- `max_runs_per_hold` es un tope entre workers (L-073, L-483).
- `hold_after_usage_limit` inserta un hold nuevo en cada rechazo repetido; contar "por fila de `role_holds`" reiniciaría el tope mientras dura la caída.

## Decisión

### 1. Configuración
- `[failover]` de `policies/quota.toml` (protegido; en el repo solo `policies/quota.toml.example`): `critical_to_api` (por defecto `false`) y `max_runs_per_hold` (por defecto 2, entre 1 y 10). Sin el archivo o sin la sección, apagado.
- Perfil API del rol: el primer `[[profiles]]` con `provider = "anthropic_api"`. Lleva `api_key_credential = "<nombre del catálogo>"`, obligatorio en ese proveedor y prohibido en los demás. Se distingue de `fallback_profile` (ADR-0030), que es para fallas transitorias del proveedor. El perfil API nunca es el principal del rol ni su `fallback_profile`, y el plan de reintento no lo vuelve a elegir: la fábrica y el worker lo rechazan (QA E4-S7), así que solo corre por failover.
- El worker publica la política en `role_failover_policies` (rol, perfil API o NULL, tope) al arrancar, con DELETE + INSERT bajo advisory lock. Con el failover apagado deja la tabla vacía: una configuración que se va no deja filas vivas (L-522).

### 2. Decisión en SQL
- `quota_failover_denial(job, ahora)` devuelve NULL si el job puede correr por la API. Si no, devuelve el motivo, en este orden: `disabled`, `not_critical`, `not_exhausted`, `no_api_profile`, `max_runs_per_hold`, `no_budget`, `no_estimate` o `insufficient_budget`.
- Exhausted = el último hold del rol está vigente con `min_priority = 4` (nada pasa). Crítico = `job_severity = 3`.
- `job_dispatchable` cambia `NOT role_held(...)` por `(NOT role_held(...) OR quota_failover_denial(j, p_now) IS NULL)`. Las demás condiciones no cambian: pausas, presupuestos, la sonda y la agrupación por TTL.
- **Tramo de hold:** el tope cuenta las filas de `quota_failovers` cuyo `stretch_seq` es el inicio del tramo. El tramo empieza en el primer hold `exhausted` posterior al último hold no `exhausted` (`release` o hold parcial `min_priority < 4`), o en el primero del rol si nunca hubo uno (corregido en RH-25: antes cortaba también si `v_prev.until <= v_cur.created_at`, lo que reabría el cupo tras cada sonda rechazada). Así ni un rechazo repetido ni una sonda rechazada reabren el cupo, mientras que una caída nueva tras recuperarse la cuota sí abre un tramo nuevo.
- **Presupuesto:** E5-S2 manda. Sin ningún presupuesto que alcance al issue (tenant, rol u objetivo) no hay failover (`no_budget`), porque si no habría una fuga de gasto sin techo. La estimación es una media exponencial (α = 0,3) de los tokens ponderados de las últimas 20 corridas del rol: primero con el perfil API y, si no hay, con cualquier perfil, porque los tokens ponderados son comparables entre proveedores (E5-S1). Sin historia, `no_estimate`: sin estimación no se puede probar que entra (igual que ADR-0035 §1). Pasa si la estimación no supera el remanente más chico hasta el umbral duro.
- El costo en USD se informa solo si hay corridas previas del perfil API. No se usa para decidir: el techo es el de tokens ponderados del presupuesto.

### 3. Checkout
- Con políticas publicadas, `checkout_where` toma el mismo advisory lock que los bulkheads. Así dos workers no ven el mismo cupo.
- Si el job salió por failover, en la misma transacción se inserta `quota_failovers` (append-only para la app, `run_id` único), se escribe `runs.profile = {name, reason: "quota_failover", hold_id, hold_seq}` y se emite `quota.failover` (rol, issue, perfil, costo estimado marcado `estimated`), que va en tiempo real.
- Un trigger en `quota_failovers` revalida el tope en la base (L-064). Si dos inserciones compiten sin el lock, el índice único `(tenant, rol, tramo, slot)` frena a la segunda.
- La corrida respeta el perfil de la reserva por encima del plan de reintento: el cambio de proveedor ocurre solo entre corridas, y la sesión es nueva porque cambió el perfil (ADR-0051).

### 4. Avisos de lo que no pasó
- `Scheduler::audit_failover` corre en cada vuelta del worker. Por cada job crítico en cola, retenido por un hold `exhausted` y con failover encendido, emite `quota.failover_denied` una sola vez por (job, tramo, motivo) cuando el motivo es `no_api_profile`, `max_runs_per_hold`, `no_budget`, `no_estimate` o `insufficient_budget`.
- Con el failover apagado no se emite nada: el comportamiento es exactamente el de ADR-0033.

### 5. Proveedor y clave
- `AnthropicApiAdapter` (CLI + API): lista blanca de entorno igual que la suscripción, más el bloqueo de `CLAUDE_CODE_OAUTH_TOKEN` (la corrida no usa el login de la suscripción). Valoriza con la tabla de precios (`provider_cost_micros = None`). Un 429 queda como `RateLimited`, sin pausar el rol. El chequeo de salud no usa la red.
- La clave es una credencial del broker con `kind = "anthropic_api_key"`. Cedar decide si el rol la recibe, tiene TTL y se revoca al terminar. El worker la pide solo en corridas del perfil API y la inyecta como `ANTHROPIC_API_KEY`, sin usar el `env_var` del catálogo, que sigue sin poder ser `ANTHROPIC_*`.
- `ProviderAdapter::admits_credential` filtra en el arnés lo que llega del broker. La suscripción nunca admite un nombre que cambie de proveedor, aunque el worker se equivoque. La API admite solo `ANTHROPIC_API_KEY` entre los nombres bloqueados.
- Una corrida de la API no toca la cuota de la suscripción: `record_quota` solo corre con el proveedor `subscription`.

## Consecuencias
- Encender el failover exige, por PR humano: `[failover]` en `policies/quota.toml`, la entrada `anthropic-api` en `policies/credentials.toml` con su permiso en `credentials.cedar`, un perfil API en el rol y un presupuesto (E5-S2).
- Kinds nuevos: `quota.failover` y `quota.failover_denied`, con `ignore` en las dos tablas de ruteo (la de producción es protegida).
- `job_dispatchable` suma `quota_failover_denial`: quien la redefina la conserva (test estructural, L-340).
- Mientras corre una corrida de failover y vence el hold, la sonda la cuenta como el job en curso del perfil (`quota_probe_busy`). Eso solo atrasa la sonda hasta que esa corrida termina.
