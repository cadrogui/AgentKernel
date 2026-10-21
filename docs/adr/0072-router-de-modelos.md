# ADR-0072 · Router de modelos (reglas estáticas, apagado por defecto)

Estado: propuesta · Fecha: 2026-10-20 · Historia: E11-S2 · Extiende ADR-0022, ADR-0030, ADR-0036 §3, ADR-0056 y ADR-0059

## Contexto
E11-S2 pide usar el modelo más barato que resuelve cada tipo de trabajo (`ARCHITECTURE.md §9.3`: pequeño para triage, resúmenes y handoff; medio para desarrollo y operación; grande para la escalación tras N fallos, el riesgo alto y la planificación de objetivos). La decisión no puede usar un LLM (invariante 1), tiene que quedar registrada en la corrida con su motivo y no puede cambiar de proveedor a mitad de corrida (el cache no viaja entre proveedores). Además: nunca un modelo retirado ni uno sin precio, y sin tabla todo sigue como hoy.

Hasta ahora el perfil de una corrida lo decidía el worker así: el del failover a la API si el checkout lo asignó (ADR-0059, marcado en `runs.profile` y protegido por trigger), si no el del plan de reintento de la corrida anterior (`handoff.retry.profile`, ADR-0030), si no el primero del rol.

## Decisión

1. **El router elige un perfil del rol, no un modelo suelto.** Todo lo que lee `runs.profile->>'name'` (recuperación y valorización tras una caída, resume vs handoff, credencial de la API, herramientas, detección del loop propio, contexto del ledger) sigue siendo cierto porque el perfil elegido existe en el rol con su modelo. Cambiar de modelo es cambiar de perfil, y `decide_session` ya trata un perfil distinto como sesión nueva (`profile_changed`): nunca se reanuda una sesión de la CLI con otro `--model`.
2. **Tabla versionada** en `AK_MODEL_ROUTING_FILE` (opcional). Sin la variable el router está apagado y el worker hace exactamente lo de antes; `runs.profile` queda `{"name"}` sin motivo. El borrador es `policies/routing_models.toml.example` (protegido, invariante 7; la extensión hace que nada lo cargue). Contenido:
   - `[router]`: `escalate_after_failures` (N, 1..=10), `success_window` (1..=200), `min_success_samples` (1..=success_window), `min_success_pct` (0..=100).
   - `[tiers]`: modelo de `small`, `medium` y `large` (ids de la tabla de precios).
   - `[tasks]`: tipo de trabajo → tier. Tipos cerrados (enum `TaskKind`): `triage`, `summary`, `handoff`, `procedure_params`, `development`, `operation`, `planning`. Un tipo sin entrada usa `medium`.
   - `[risk]`: tier mínimo por clase (`R0`..`R3`).
   - `[events]`: kind del evento de origen del issue → tipo de trabajo.
   - `[roles.<rol>]`: **solo los roles listados se enrutan** (opt-in); `task` (tipo por defecto del rol), `tasks` (tipo → tier, gana sobre el global) y `profiles` (tier → nombre de perfil, gana sobre el modelo de `[tiers]`).
3. **Validación al arrancar** (el worker no arranca con una tabla inválida, como el PDP): claves desconocidas, topes fuera de rango, modelos de `[tiers]` sin precio en `AK_PRICES_FILE` y, para cada rol listado que el worker carga, los tres tiers tienen que resolver a un perfil del rol que no sea el de failover a la API (QA E4-S7: la API de failover solo corre por failover). Un rol listado que este worker no carga solo deja un aviso: la misma tabla sirve a workers con otros roles. Sin override, el tier resuelve al primer perfil del rol cuyo modelo es el de `[tiers]` (o su id con fecha, `-AAAAMMDD`).
4. **Precedencia** en `run_job`: failover de cuota (SQL, intocable) → plan de reintento del proveedor (`handoff.retry.profile`) → router (si la tabla existe y lista el rol) → primer perfil. El router nunca actúa sobre una corrida de failover ni pisa un reintento: el cambio de proveedor tras una falla transitoria ocurre por el plan de reintento, siempre en un wake nuevo, y una corrida tiene un solo perfil.
5. **Decisión pura** (`ak_domain::model_routing::decide`, sin reloj ni base), con entradas que arma el worker en SQL:
   - Tipo de trabajo: `[events]` del kind del evento de origen → `task` del rol → `development`.
   - Tier base: `tasks` del rol → `[tasks]` global → `medium`. Motivo `task`.
   - Riesgo: `risk_class` del issue; si su tier mínimo es mayor, sube. Motivo `risk`.
   - Fallos: corridas terminadas del issue desde el último reset del breaker, de la más nueva a la más vieja, hasta la primera con progreso. Cuenta como fallo una corrida `completed` o `failed` con `progressed = false` (verificador en rojo o sin avance). No cuentan ni cortan la racha las fallas del proveedor (`handoff.retry`), la cuota (`driver_outcome = usage_limit`) ni las de infraestructura, lease, presupuesto, aprobación o herramienta larga: no dicen nada del modelo. Con N o más fallos, `large`. Motivo `escalation`.
   - Historial por perfil: de las últimas `success_window` corridas del rol con ese perfil y `progressed` fijado, el porcentaje con progreso. Con al menos `min_success_samples` y por debajo de `min_success_pct`, sube un tier (una vez). Motivo `low_success`.
   - Presupuesto: `budgets::remaining_for_run` (lo más restrictivo de tenant, objetivo, rol) contra la estimación del perfil (`role_failover_estimate`, EWMA de las últimas 20 corridas del perfil o, sin historia del perfil, del rol; sin ninguna, no limita). Si no alcanza, baja un tier hasta que alcance o llegue a `small` o al piso de riesgo (nunca por debajo). Motivo `budget`. Gana sobre la escalación: el presupuesto más restrictivo manda (ADR-0022).
   - Elegibilidad: el perfil del tier tiene que tener precio y no estar retirado. Retirado = el `model.retirement_scheduled` interno más nuevo de su modelo (ADR-0036 §3) con fecha firme y `retires_on` ≤ hoy. Si no es elegible, se busca hacia arriba y después hacia abajo hasta el piso de riesgo (ante la duda, el más capaz). Motivo `ineligible`.
   - Sin ningún perfil elegible: la corrida no se lanza (asiento en cero por `record_unlaunched`), el job falla y el issue queda `blocked` con `model_unavailable` (migración `20261021070000`). Nunca se cae al perfil de siempre si su modelo está retirado.
6. **Registro**: `runs.profile = {"name", "model", "reason", "router": {"task", "tier", "base_tier", "failures", "table"}}`, donde `reason` es el último motivo que movió el tier (`task` si nada lo movió) y `table` los primeros 16 hex del sha256 del archivo. Los lectores existentes solo miran `name`. Sin evento nuevo: la decisión vive en la corrida y en el log (`router de modelos`).

7. **Unión con E13-S2 (experimentos A/B).** El router resuelve los tiers en cada corrida con los perfiles del `role` que recibe `run_job` (el de un brazo puede pisar `profiles`), nunca con el rol cargado al arrancar; la validación al arrancar es sobre el rol base. Si los perfiles del brazo no resuelven los tres tiers, la corrida no se lanza y el issue queda `blocked`/`model_unavailable` (`runs.profile.router.unresolved`).

## Consecuencias
- Para enrutar un rol, un humano agrega perfiles con los tres modelos al rol (protegido) y el rol a la tabla (protegida). Mientras tanto el router está apagado o no lista el rol y no cambia nada.
- El retiro solo se ve si el chequeo semanal está configurado (`[model-deprecations]` de `infra/versions.toml`, configurado en main desde el 2026-10-16, D11). Sin él, "retirado" nunca es cierto y solo queda la guarda de precio (estática, al arrancar). Es una limitación honesta, no un "sin novedades". Por modelo vale el aviso más nuevo (una postergación reemplaza la fecha) y una fecha "not sooner than" (`tentative`) no retira salvo que la fuente diga `Retired` (QA E11-S2).
- El piso de riesgo (`[risk]`) acota todo: ni el presupuesto ni la búsqueda por elegibilidad bajan de él. Si el presupuesto no alcanza en el piso, la corrida va en el piso y la corta la guarda de presupuesto; si en el piso y arriba no hay perfil elegible, `model_unavailable` (QA E11-S2).
- Con experimentos (E13-S2, ADR-0073) el router resuelve los tiers con los perfiles del brazo de la corrida; al arrancar, cada brazo de un rol enrutado tiene que resolver los tres tiers o el worker no arranca (QA E11-S2).
- Las corridas no lanzadas (`reason = model_unavailable`) no cuentan en la racha de fallos ni en el historial del perfil (QA E11-S2).
- `[events]` se indexa por kind, sin fuente: un emisor de hooks con un schema registrado elige su kind. El peor caso queda acotado (tier del mismo rol, presupuesto, breaker); mapear solo kinds de fuentes confiables.
- El modelo pequeño para `handoff` es una decisión de tabla, no del agente: el worker no genera handoffs con un modelo (E4-S4 los extrae sin LLM); el tipo `handoff` existe para issues cuyo origen o rol lo declare.
- El breaker (ADR-0022) sigue pausando con sus propios umbrales; si `consecutive_failures` del breaker es ≤ N, el issue se pausa antes de escalar. El borrador usa N = 2 y el breaker por defecto es 3.
- El historial es por perfil (por lo tanto por modelo dentro del rol) y estático; un optimizador estadístico es E15.
- Costo: cuatro consultas chicas por corrida enrutada (origen, fallos, historial y estimación por perfil del rol, retiros), solo con el router encendido.
