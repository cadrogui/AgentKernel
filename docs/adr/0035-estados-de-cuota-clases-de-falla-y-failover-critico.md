# ADR-0035 · Estados de cuota honestos, clases de falla del breaker y failover crítico a la API

Estado: aceptada · Fecha: 2026-10-08

## Contexto
El 2026-10-08 se analizó OmniRoute (`diegosouzapw/OmniRoute`, MIT), un gateway local con unos 370 proveedores. **No se usa ni como dependencia ni como gateway.** Su "Stealth Guide" falsifica el tráfico de `claude-cli` (fingerprint del header de facturación), imita la huella TLS de Chrome, usa cookies web de claude.ai e instala una CA raíz MITM: eso viola los términos de Anthropic y choca con E4-S5. Además, su compresión de prompts rompe el invariante 4. Mikel pidió adaptar las ideas que tuvieran sentido, con el failover a la API apagado por defecto.

Al revisar la rama de presupuestos y breaker (E5-S2/E5-S3/E6-S1, `worktree-agent-a129b575…`, QA aprobado, sin merge) apareció un choque con ADR-0033:
- `job_outcome_for` convierte `FailureKind::UsageLimit` y `RateLimited` (también `Timeout`, `Spawn`, `NotLoggedIn`) en `JobOutcome::InfraFailure`.
- `RunTrace::failed` cuenta `InfraFailure` y `LeaseExpired` como fallas consecutivas.
- Resultado: cinco rechazos por cuota seguidos pausan el rol por `consecutive_failures`, y eso exige un reset humano. La ventana agotada termina anulando la reanudación automática.

## Decisión

### 1. Estados de cuota honestos (E4-S6; afina ADR-0033 §1)
- El `QuotaGate` trabaja con cinco estados por ventana:
  - `healthy`: la fuente informó capacidad por debajo de `warn`.
  - `approaching_limit`: entre `warn` y el rechazo, o `status = allowed_warning`.
  - `exhausted`: **solo** con `status = rejected` o `UsageLimit`.
  - `unavailable`: la observación existe pero es más vieja que la ventana misma (más de 5 h, o más de 7 días para la semanal).
  - `unknown`: nunca hubo observación.
- **`unknown` y `unavailable` no son `exhausted`:** dejan pasar el trabajo como `healthy`, y si de verdad no hay cuota, lo frena el rechazo real (que no gasta tokens) con su hold.
- La EWMA de costo por corrida es una estimación local: se usa para decidir si un trabajo "entra", pero nunca se muestra como dato del proveedor. En la API y en los avisos va marcada como `estimated`.
- Precedencia de fuentes: `rate_limit_event` de la corrida, luego `UsageLimit` con `resets_at` y por último la estimación local. No hay endpoint no documentado (ADR-0033).

### 2. Clases de falla: el breaker solo cuenta las del agente (E5-S3, corrige la rama)
- **Cuentan para el breaker** (fallas del agente o del trabajo): `Failed` por `Execution`, `Api` (4xx que no sean de cuenta), `CorruptOutput`, `MissingResult` y `OutOfMemory`, además de "sin progreso" y `token_spike`.
- **Nunca cuentan** (son del entorno o de la cuenta):
  - `UsageLimit` y `RateLimited`: los maneja el hold de cuota de ADR-0033.
  - `NotLoggedIn`: va a un hold del perfil con motivo `auth` y aviso en tiempo real, porque necesita un humano para volver a loguear.
  - `Spawn`, `LeaseExpired`, `Cancelled` y `Timeout` de infraestructura (proceso que no arrancó, worker caído): los cubren los reintentos del job y el latido del worker (ADR-0034 §2).
- `Timeout` del agente, es decir con la corrida viva y haciendo cosas hasta `run_timeout_secs`, sí cuenta, porque es un agente que da vueltas. El driver separa `Timeout { stalled: bool }`: un timeout sin actividad en el stream es de infraestructura; con actividad, es del agente.
- Una corrida trabada (`run.stalled`) no "enfría" la cuenta ni abre holds de cuota.
- Implementación: `RunTrace::failed` pasa a leer la clase (`driver_outcome`) y no solo el `JobOutcome`. Hay que hacerlo en la rama antes de su merge, o como primer cambio después, siempre antes de cualquier corrida real sostenida.

### 3. Experimento de salida concisa (E13-S2)
- Una regla en la sección `rules` de L0, idéntica para todo el rol (invariante 4, sin romper el cache): responder sin preámbulos ni resúmenes de lo ya hecho, con los mensajes de commit y los handoff fuera de la regla.
- Se mide on/off con tokens ponderados (el output pesa unas 5 veces más) y tasa de éxito. Si no mejora, se apaga.
- **No** se reescribe el input (el "caveman" de OmniRoute): cambia el significado, rompe el L0 byte a byte y anula el cache.

### 4. Failover a la API para trabajo crítico (E4-S7) — apagado por defecto
- **Cuándo aplica:** solo si `[failover] critical_to_api = true` en `policies/quota.toml` (archivo protegido, invariante 7; sin el archivo o sin la clave, queda apagado). Además el trabajo tiene que ser `critical` y la ventana de la suscripción tiene que estar `exhausted` con un hold vigente.
- **Qué hace:** ese trabajo corre con el perfil API del rol (E4-S1). Si el rol no tiene perfil API configurado, no hay failover y el trabajo espera el hold.
- **Límites:**
  - el cambio de proveedor ocurre solo entre corridas, nunca dentro de una (igual que E11-S2);
  - el presupuesto de E5-S2 manda: si la corrida no entra en el remanente del rol (EWMA de costo del perfil API), no hay failover; el aviso al 80% y la pausa al 100% aplican igual;
  - tope propio `max_runs_per_hold` (2 por defecto) por hold, para que una alerta que se repite no vacíe el presupuesto mientras dura la pausa.
- **Registro:** cada failover emite `quota.failover` en tiempo real, con el rol, el issue, el perfil y el costo estimado. La corrida queda con `runs.profile = api` y el motivo. El ledger asienta el costo real.
- **Nada de suscripciones compartidas, de imitar a la CLI ni de proveedores fuera de la allowlist:** el failover es a la API oficial con una key que emite el broker (E3-S2).

## Consecuencias
- La rama de E5-S3 necesita un cambio (punto 2) antes de que la cuota proactiva funcione como se pidió. Es la primera tarea al retomar esa rama.
- E4-S6 suma los estados honestos. Nace E4-S7 (3 puntos, S3a, porque depende de E5-S2). E13-S2 suma el experimento de salida concisa (siete en total).
- Eventos nuevos: `quota.failover` y `role.held` con motivo `auth`, con su regla en el router y entrada en `known_events.json`.
- Con el failover apagado, que es el defecto, el comportamiento es exactamente el de ADR-0033.
