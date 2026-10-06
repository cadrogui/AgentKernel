# Backlog de AgentKernel

Documento canónico. Cada historia es una unidad que Claude Code puede tomar completa: lenguaje, crate, patrón, criterios de aceptación y dependencias. Los criterios se escriben como Dado / Cuando / Entonces y se traducen a tests antes de implementar.

## Convenciones

- IDs: `E<epic>-S<historia>`. Las referencias cruzadas usan ese ID.
- Puntos: Fibonacci (1, 2, 3, 5, 8, 13). Capacidad de referencia: 20–25 puntos por sprint de dos semanas con un senior y Claude Code.
- Fases: 0 (fundaciones), 1 (MVP), 2 (ahorro y proveedores), 3 (cristalización y UI), 4 (SaaS).
- Lenguaje por defecto: Rust. Python solo donde la historia lo diga y por el motivo que diga.
- Toda historia que toque la API regenera `docs/openapi.json`; toda historia que toque el esquema agrega una migración versionada.

## Definition of Done (aplica a todas las historias)

- [ ] Tests de los criterios de aceptación automatizados y en verde.
- [ ] `cargo clippy --workspace -- -D warnings` limpio; `cargo fmt` aplicado.
- [ ] Sin `unsafe` nuevo sin justificación en el PR.
- [ ] Spans y métricas para cualquier flujo nuevo (correlation id propagado).
- [ ] Invariantes de `CLAUDE.md` respetadas; el check de CI "sin LLM en el plano de control" pasa.
- [ ] Documentación actualizada según la REGLA DE ORO: ADR si cambió una decisión, `docs/ROADMAP.md` si cambió el plan, README del crate tocado.
- [ ] Migración versionada si cambió el esquema; OpenAPI regenerado si cambió la API.

## Plantilla de historia

```
### E<n>-S<m> · <título>
- Fase / Sprint · Puntos · Depende de
- Lenguaje y crate
- Patrón
- Objetivo: una frase.
- Alcance: qué entra.
- Criterios de aceptación: Dado / Cuando / Entonces.
- Fuera de alcance: qué no entra, para evitar inflar.
```

---

## Fase 0 · Fundaciones y baseline

### E0 · Fundaciones

### E0-S1 · Workspace, CI y guardas de arquitectura
- Fase 0 / Sprint 0 · 3 puntos · Depende de: nada
- Rust, raíz del workspace
- Patrón: —
- Objetivo: que cualquier commit se construya, se linte y se pruebe igual en local y en CI.
- Alcance: `Cargo.toml` de workspace con los crates listados en `docs/ARCHITECTURE.md §11` (vacíos salvo `lib.rs`), `justfile` con `dev`, `test`, `lint`, `migrate`, `evals`; CI con build, clippy, fmt, tests; pre-commit con fmt y clippy; `#![forbid(unsafe_code)]` en todos los crates salvo `supervisor` (que lo justifica por crate).
- Criterios de aceptación:
  - Dado un clon limpio, cuando corre `just test`, entonces compila y pasa en menos de 10 minutos en CI.
  - Dado un crate del plano de control (`domain`, `store`, `ingress`, `rules`, `scheduler`, `policy`, `broker`, `ledger`), cuando una dependencia o un string contiene `api.anthropic.com`, `api.openai.com`, `bedrock-runtime` o `/v1/messages`, entonces el check `just lint-arch` falla con el crate y la línea.
  - Dado un PR que toca `policies/`, `roles/` o `infra/versions.toml`, cuando se abre, entonces CODEOWNERS exige revisión humana.
- Fuera de alcance: release pipeline, imágenes de producción.

### E0-S2 · Postgres, migraciones y entorno de desarrollo
- Fase 0 / Sprint 0 · 3 puntos · Depende de: E0-S1
- Rust, `crates/store`, `infra/docker-compose.yml`
- Patrón: Repository
- Objetivo: una sola base, migraciones versionadas y tests de integración reproducibles.
- Alcance: sqlx con migraciones en `migrations/`, pool y configuración por variables de entorno, `docker-compose` con Postgres 16, `testcontainers` para tests de integración, `just dev` levanta Postgres + server + worker.
- Criterios de aceptación:
  - Dado un Postgres vacío, cuando corre `just migrate` dos veces, entonces la segunda vez no aplica nada y sale 0.
  - Dado un test marcado `#[sqlx::test]`, cuando corre en CI, entonces usa un contenedor efímero y no depende de estado local.
  - Dado `just dev`, cuando termina, entonces `curl localhost:8080/health` responde 200 en menos de 60 s.
- Fuera de alcance: réplicas, backups.

### E0-S3 · Dominio y máquinas de estado
- Fase 0 / Sprint 0 · 5 puntos · Depende de: E0-S1
- Rust, `crates/domain`
- Patrón: State (enums exhaustivos con transiciones como funciones), newtypes para IDs
- Objetivo: que las transiciones inválidas sean errores de tipo o errores explícitos, nunca estados corruptos.
- Alcance: tipos `Issue`, `Job`, `Run`, `Approval`, `Procedure`, `CanonicalEvent`, `Usage`, `RiskClass`; transiciones según `docs/ARCHITECTURE.md §6`; serialización serde estable.
- Criterios de aceptación:
  - Dado un `Issue` en `done`, cuando se intenta `lease()`, entonces devuelve `Err(InvalidTransition)` y el estado no cambia.
  - Dado cualquier secuencia aleatoria de transiciones válidas (proptest), cuando se aplica, entonces el estado final es alcanzable según el diagrama y ninguna transición sale de un estado terminal (terminales por entidad en `docs/ARCHITECTURE.md §6`; reformulado por el riesgo R8).
  - Dado un `Approval` cuyo `artifact_hash` cambia, cuando se evalúa, entonces pasa a `superseded`.
- Fuera de alcance: persistencia (va en `store`).

### E0-S4 · Observabilidad base
- Fase 0 / Sprint 0 · 3 puntos · Depende de: E0-S2
- Rust, `crates/ak-server`, `crates/ak-worker`
- Patrón: Correlation ID
- Objetivo: seguir un evento desde el webhook hasta el asiento del ledger con un solo id.
- Alcance: `tracing` con exporter OTLP, propagación de `correlation_id` por headers y por columnas, endpoint `/metrics` Prometheus, métricas declaradas en `docs/ARCHITECTURE.md §12` registradas aunque valgan 0.
- Criterios de aceptación:
  - Dado un webhook de prueba, cuando se procesa, entonces existe una traza con spans `ingress`, `rules`, `scheduler` bajo el mismo `correlation_id`.
  - Dado el server recién levantado, cuando se consulta `/metrics`, entonces aparecen `wakes_idle_total` y `cache_hit_ratio` con valor inicial.
- Fuera de alcance: dashboards de Grafana.

### E0-S5 · Baseline de tokens con Paperclip + RTK
- Fase 0 / Sprint 0 · 5 puntos · Depende de: nada (manual)
- Operación; resultados en `docs/evals/baseline.md`
- Patrón: —
- Objetivo: tener el número que la plataforma tiene que superar.
- Alcance: seleccionar 20–30 issues reales de los repos del usuario (sanitizados) en `evals/issues/`; correr Paperclip con `skipTimerWhenNoActionableWork`, topes diarios y RTK instalado durante una semana; registrar tokens ponderados por issue entregado, tasa de éxito, wakes ociosos.
- Criterios de aceptación:
  - Dado el set de issues, cuando termina la semana, entonces `docs/evals/baseline.md` tiene la metodología, el número de tokens ponderados por issue entregado y la tasa de éxito, con los datos crudos en `evals/baseline/`.
  - Dado el reporte, cuando se lee, entonces se puede reproducir el cálculo desde los datos crudos con un script en `crates/evals`.
- Fuera de alcance: comparar proveedores.

### E0-S6 · Imagen base del sandbox
- Fase 0 / Sprint 0 · 3 puntos · Depende de: E0-S1
- Dockerfile en `infra/sandbox/`, versiones en `infra/versions.toml`
- Patrón: —
- Objetivo: una imagen reproducible con todo lo que un agente necesita y nada más.
- Alcance: Claude Code CLI, RTK, git, gh, kubectl, terraform, usuario sin privilegios, sin credenciales, `rtk init` aplicado al usuario del contenedor, filtro propio de Terraform (`infra/sandbox/rtk/terraform-plan.toml`).
- Criterios de aceptación:
  - Dado `infra/versions.toml`, cuando se construye la imagen dos veces, entonces el digest de las herramientas instaladas coincide (`claude --version`, `rtk --version`).
  - Dado la imagen, cuando se escanea en busca de secretos, entonces no hay ninguno.
  - Dado un `terraform plan` de prueba con 300 líneas y un `destroy`, cuando pasa por RTK, entonces la salida conserva todas las líneas con `destroy`/`replace` y el resumen final.
- Fuera de alcance: imágenes por rol.

---

## Fase 1 · MVP

### E1 · Ingress y event log

### E1-S1 · Event log append-only con idempotencia
- Fase 1 / Sprint 1 · 5 puntos · Depende de: E0-S2, E0-S3
- Rust, `crates/store`
- Patrón: Event Sourcing, Idempotent Receiver
- Objetivo: una fuente de verdad inmutable y a prueba de reenvíos.
- Alcance: tabla `events` con `seq` monotónico, índice único `(tenant_id, dedupe_key)`, rol de base de datos sin UPDATE/DELETE sobre `events`, `append()` que devuelve `Inserted | Duplicate`.
- Criterios de aceptación:
  - Dado un evento con `dedupe_key` K, cuando se envía dos veces, entonces hay una fila y la segunda llamada devuelve `Duplicate` sin error.
  - Dado el rol de aplicación, cuando intenta `UPDATE events`, entonces Postgres rechaza por permisos.
  - Dado 10.000 appends concurrentes, cuando terminan, entonces `seq` no tiene huecos visibles para lectores que leen por `seq` confirmado.
- Fuera de alcance: particionado.

### E1-S2 · Ingress de GitHub
- Fase 1 / Sprint 1 · 5 puntos · Depende de: E1-S1
- Rust, `crates/ingress`
- Patrón: Message Translator, Pipes & Filters
- Objetivo: convertir webhooks de GitHub en eventos canónicos verificados.
- Alcance: verificación HMAC-SHA256 (`X-Hub-Signature-256`), `X-GitHub-Delivery` como `dedupe_key`, normalización de `push`, `pull_request`, `check_suite`, `check_run`, `issue_comment`, `pull_request_review`, `deployment_status`; fixtures grabadas en `crates/ingress/fixtures/github/`.
- Criterios de aceptación:
  - Dado un payload con firma inválida, cuando llega, entonces responde 401 y no se escribe ningún evento.
  - Dado cada fixture, cuando se normaliza, entonces produce el `CanonicalEvent` esperado (snapshot test) con `subject.repo` y `subject.pr` correctos.
  - Dado un `check_suite.completed` con conclusión `failure`, cuando se normaliza, entonces el payload incluye solo los checks fallidos y sus URLs, nunca el log completo.
  - Dado un webhook causado por el propio actor de la plataforma (comentario, push o review hechos con la identidad del agente), cuando se normaliza, entonces el evento queda marcado como propio (`subject.self_actor = true`, escrito solo después de verificar la identidad del emisor) para que no se asocie al issue ni dispare `PendingEvents` (eco del agente, ADR-0003 y ADR-0020).
  - Dado un webhook de un tercero, con firma válida y `"actor": "self"` (o `self_actor`) en el cuerpo, cuando se normaliza, entonces `subject.self_actor` queda ausente o en `false`: la marca sale solo de la identidad verificada del emisor (`sender.login` o app id configurados), nunca de un campo del payload (ADR-0023).
- Fuera de alcance: GitLab (E12-S1).

### E1-S3 · Ingress de Alertmanager y Grafana
- Fase 1 / Sprint 1 · 3 puntos · Depende de: E1-S1
- Rust, `crates/ingress`
- Patrón: Message Translator
- Objetivo: convertir alertas en eventos con `fingerprint` estable.
- Alcance: payload v4 de Alertmanager (`firing`/`resolved`, `groupKey`, `fingerprint`), webhook de Grafana unificado, severidad normalizada, `dedupe_key = fingerprint + status + startsAt`.
- Criterios de aceptación:
  - Dado la misma alerta `firing` repetida por `repeat_interval`, cuando llega, entonces se registra como evento `alert.repeated` y no como nueva alerta.
  - Dado una alerta que pasa a `resolved`, cuando llega, entonces el evento `alert.resolved` lleva el mismo `fingerprint` que el `firing`.
  - Dado una alerta cuya severidad sube de `warning` a `critical`, cuando llega, entonces el evento marca `escalated = true`.
- Fuera de alcance: enriquecimiento (E12-S2).

### E1-S4 · Hooks genéricos firmados
- Fase 1 / Sprint 1 · 3 puntos · Depende de: E1-S1
- Rust, `crates/ingress`
- Patrón: Idempotent Receiver, Schema Registry
- Objetivo: aceptar eventos de cualquier sistema sin abrir la puerta a reenvíos ni basura.
- Alcance: HMAC con secreto por hook, header de timestamp con ventana de 5 minutos, nonce único, JSON Schema por `kind` en `policies/hooks/*.schema.json`, eventos inválidos guardados como `hook.rejected` para auditoría.
- Criterios de aceptación:
  - Dado un hook con timestamp de hace 10 minutos, cuando llega, entonces responde 401 y registra `hook.rejected` con motivo `stale`.
  - Dado un nonce ya usado, cuando llega, entonces responde 409.
  - Dado un payload que no cumple el schema de su `kind`, cuando llega, entonces responde 422 y registra `hook.rejected` con el error de validación.
  - Dado un hook genérico con `actor`/`self_actor` en su payload o su subject, cuando llega, entonces el evento nunca tiene `subject.self_actor`: los hooks genéricos no pueden marcarse como propios (ADR-0023).
- Fuera de alcance: UI de administración de hooks.

### E1-S5 · Outbox transaccional y bus interno
- Fase 1 / Sprint 1 · 3 puntos · Depende de: E1-S1
- Rust, `crates/store`
- Patrón: Transactional Outbox, LISTEN/NOTIFY
- Objetivo: que ningún evento confirmado se quede sin procesar y que ningún consumidor dependa de recibirlo una sola vez.
- Alcance: tabla `outbox` escrita en la misma transacción que `events`, relay que publica por `NOTIFY` y marca `published_at`, reintento al arranque de lo no publicado.
- Criterios de aceptación:
  - Dado un relay que muere entre el commit y el `NOTIFY`, cuando reinicia, entonces publica el evento pendiente y el consumidor lo procesa una sola vez (idempotencia por `event_id`).
  - Dado 1.000 eventos, cuando se procesan, entonces cada consumidor recibe cada `event_id` al menos una vez y no actúa dos veces (test con contador).
- Fuera de alcance: broker externo.

### E2 · Reglas y scheduler

### E2-S1 · Router por contenido
- Fase 1 / Sprint 1 · 5 puntos · Depende de: E1-S5, E0-S3
- Rust, `crates/rules`
- Patrón: Content-Based Router
- Objetivo: decidir en código, sin LLM, qué hacer con cada evento.
- Alcance: reglas declarativas en `policies/routing.toml` compiladas a tipos en el arranque (falla si una regla es inválida); acciones `create_issue`, `update_issue`, `annotate`, `ignore`, `direct_action`; cada regla declara rol, prioridad y clase de riesgo esperada.
- Criterios de aceptación:
  - Dado `check_suite.completed` fallido sobre un PR abierto por un agente, cuando se enruta, entonces produce `update_issue` sobre el issue del PR con el resumen de checks fallidos.
  - Dado un evento sin regla, cuando se enruta, entonces se registra `rules.unmatched` y no se crea trabajo.
  - Dado el set de fixtures de ingress, cuando corre el test de cobertura de reglas, entonces cada `kind` conocido tiene al menos una regla o una exclusión explícita.
  - Dado un evento marcado como propio del actor de la plataforma (E1-S2: `subject.self_actor = true`) con `source` que puede verificar al emisor (`github`, `internal`), cuando se enruta, entonces no se asocia al issue (`attach_event`) ni crea trabajo: se registra como anotación y no dispara `PendingEvents`.
  - Dado un evento de una fuente que no verifica al emisor (`alertmanager`, `grafana`, `hook`) con `subject.self_actor = true`, o cualquier evento con `payload.actor = "self"`, cuando se enruta, entonces la marca no tiene efecto (una alerta crea su issue igual).
  - Dado N eventos con la misma huella nueva enrutados en paralelo, cuando terminan, entonces hay un solo issue activo con esa huella.
- Fuera de alcance: recarga en caliente de reglas.

### E2-S2 · Coalescing por ventanas
- Fase 1 / Sprint 2 · 5 puntos · Depende de: E2-S1
- Rust, `crates/rules`, `crates/scheduler`
- Patrón: Aggregator
- Objetivo: que una tormenta de eventos produzca un wake, no cien.
- Alcance: `coalesce_key` por issue y clase de evento, ventana configurable por rol y clase (urgente = 0), agregación del contenido en un solo `update_issue`, `not_before` en el job.
- Criterios de aceptación:
  - Dado 10 fallos de CI del mismo PR en 2 minutos y una ventana de 5, cuando cierra la ventana, entonces hay un solo job con el resumen agregado de los 10.
  - Dado un evento de incidente `critical`, cuando llega durante una ventana abierta del mismo rol, entonces se despacha de inmediato sin esperar.
  - Dado un job ya en `leased`, cuando llegan eventos nuevos del mismo `coalesce_key`, entonces se anotan en el issue y se crea un job nuevo que espera a que termine el actual.
- Fuera de alcance: ventanas adaptativas.

### E2-S3 · Cola de trabajo con leases
- Fase 1 / Sprint 2 · 8 puntos · Depende de: E0-S3, E1-S5
- Rust, `crates/scheduler`
- Patrón: Competing Consumers, lease con heartbeat
- Objetivo: que cada job lo ejecute exactamente un worker, aunque los workers mueran.
- Alcance: `jobs` con `lease_until`, `worker_id`, `attempts`; checkout con `FOR UPDATE SKIP LOCKED`; heartbeat que extiende el lease; expiración que reencola con `attempts + 1`; `max_attempts` por rol; estado `failed` al agotarlos.
- Criterios de aceptación:
  - Dado 20 workers y 1.000 jobs, cuando se ejecutan, entonces cada job se ejecuta exactamente una vez y no hay deadlocks (test de integración con contador por job).
  - Dado un worker que muere con un lease activo, cuando pasa `lease_ttl + grace`, entonces el job vuelve a `queued` con `attempts` incrementado y lo toma otro worker.
  - Dado un job con `attempts == max_attempts`, cuando falla otra vez, entonces pasa a `failed` y emite `job.failed`.
  - Dado un lease, cuando el heartbeat llega cada `ttl/3`, entonces el lease nunca expira durante una corrida sana de 2 horas.
- Fuera de alcance: prioridad (E2-S4).

### E2-S4 · Prioridad y bulkheads
- Fase 1 / Sprint 2 · 5 puntos · Depende de: E2-S3
- Rust, `crates/scheduler`
- Patrón: Priority Queue, Bulkhead
- Objetivo: que lo urgente salga primero y que un rol o tenant no se coma a los demás.
- Alcance: prioridad = (severidad, mención humana, prioridad del objetivo, antigüedad con aging); topes de concurrencia por rol y por tenant; cola por rol.
- Criterios de aceptación:
  - Dado 100 jobs de baja prioridad y 1 crítico, cuando hay un cupo libre, entonces el crítico sale primero.
  - Dado un job de baja prioridad que espera, cuando pasan N minutos, entonces su prioridad efectiva sube (aging) y sale antes de que se agote la cola alta (sin inanición en el test).
  - Dado un rol con tope 3, cuando hay 10 jobs listos, entonces nunca hay más de 3 corridas simultáneas de ese rol.
- Fuera de alcance: cuotas justas entre tenants (fase 4).

### E2-S5 · Cero wakes sin trabajo
- Fase 1 / Sprint 2 · 3 puntos · Depende de: E2-S3
- Rust, `crates/scheduler`
- Patrón: —
- Objetivo: eliminar el heartbeat que despierta al LLM.
- Alcance: `is_actionable(issue)` en SQL (hay evento nuevo, aprobación resuelta, dependencia desbloqueada o KR cambiado); vivacidad por lease y heartbeat del worker, nunca por el modelo; métrica `wakes_idle_total`.
- Criterios de aceptación:
  - Dado un entorno sin eventos durante 24 horas (soak), cuando termina, entonces `runs` no tiene filas nuevas y `wakes_idle_total == 0`.
  - Dado un issue abierto sin cambios, cuando corre el scheduler, entonces no crea job.
  - Dado una corrida que termina sin cambiar el estado del issue, cuando se registra, entonces se cuenta en `runs_without_progress{role}` (insumo del breaker E5-S3).
- Fuera de alcance: —

### E2-S6 · Agrupación por TTL de rol
- Fase 1 / Sprint 2 · 5 puntos · Depende de: E2-S4, E2-S5
- Rust, `crates/scheduler`
- Patrón: Strategy
- Objetivo: alinear los wakes con el cache de prompts para que el prefijo se escriba una vez por hora, no por wake.
- Alcance: EWMA de la separación entre wakes por rol; política `ttl_policy` por rol (`5m`, `1h`, `auto`); con `auto`, separación media < 60 min → `1h`; trabajo no urgente espera hasta la ventana de ráfaga si el rol está frío; urgente pasa directo; reloj inyectable para tests.
- Criterios de aceptación:
  - Dado un rol con separación media de 20 minutos, cuando se consulta la política, entonces devuelve `1h`.
  - Dado un rol caliente (último wake hace 10 minutos con TTL 1h) y un job no urgente, cuando llega, entonces se despacha de inmediato.
  - Dado un rol frío y un job no urgente, cuando llega, entonces espera hasta `batch_window` o hasta que se acumulen `batch_min` jobs, lo que ocurra primero.
  - Dado un job urgente, cuando llega con el rol frío, entonces sale de inmediato.
- Fuera de alcance: predicción de carga.

### E3 · Supervisor y sandbox

### E3-S1 · Runner de sandbox con Docker
- Fase 1 / Sprint 2 · 8 puntos · Depende de: E0-S6
- Rust, `crates/supervisor` (bollard)
- Patrón: Bulkhead, Supervision tree, Reconciler
- Objetivo: un contenedor por corrida, con límites y sin red libre.
- Alcance: crear/arrancar/esperar/destruir contenedor desde la imagen base; volumen de workspace por corrida; límites de CPU, memoria y pids; red con egress por allowlist (proxy o red interna); timeout por corrida; reconciliador que elimina contenedores huérfanos con etiqueta `ak.run_id` sin job activo.
- Criterios de aceptación:
  - Dado un proceso que excede la memoria, cuando el kernel lo mata, entonces la corrida termina en `failed` con motivo `oom` y el contenedor se elimina.
  - Dado un `curl` a un host fuera del allowlist, cuando se ejecuta dentro del sandbox, entonces falla por red y el intento queda en la traza.
  - Dado un worker matado con `kill -9` con 5 corridas activas, cuando otro worker arranca, entonces el reconciliador elimina los 5 contenedores en menos de 2 minutos.
- Fuera de alcance: microVMs (fase 4).

### E3-S2 · Inyección de credenciales efímeras
- Fase 1 / Sprint 3 · 3 puntos · Depende de: E3-S1, E6-S4
- Rust, `crates/supervisor`
- Patrón: —
- Objetivo: que las credenciales vivan solo en el sandbox y solo mientras dura la corrida.
- Alcance: inyección como archivos con permisos 0600 o variables de entorno al arranque; filtro de redacción sobre stdout/stderr/trazas con los valores inyectados; expiración ≤ duración máxima de la corrida.
- Criterios de aceptación:
  - Dado una corrida con credenciales, cuando se busca cualquier valor inyectado en la traza almacenada, entonces no aparece.
  - Dado una credencial con expiración de 30 minutos y una corrida de 45, cuando pasa el minuto 30, entonces la herramienta falla por auth y la corrida solicita renovación al broker en vez de abortar.
- Fuera de alcance: rotación automática.

### E3-S3 · RTK en el sandbox
- Fase 1 / Sprint 2 · 3 puntos · Depende de: E0-S6, E4-S2
- Rust, `crates/supervisor`, `infra/sandbox/rtk/`
- Patrón: Decorator (sobre la salida de herramientas)
- Objetivo: que toda salida de bash llegue comprimida al modelo.
- Alcance: hook PreToolUse de RTK activo en el arnés CLI aunque `--setting-sources` esté vacío (settings explícitos por archivo); filtro propio de Terraform; `rtk gain` recogido al final de cada corrida al ledger como `rtk_bytes_saved`.
- Criterios de aceptación:
  - Dado un agente que ejecuta `git status`, cuando se revisa la telemetría de RTK de la corrida, entonces el comando aparece reescrito a `rtk git status`.
  - Dado una corrida, cuando termina, entonces `ledger_entries` tiene `rtk_bytes_saved` para esa corrida.
  - Dado `terraform plan` con `destroy`, cuando pasa por el filtro propio, entonces conserva las líneas de `destroy`/`replace` y las últimas 15 líneas.
- Fuera de alcance: contribuir filtros upstream.

### E3-S4 · Herramientas largas en background
- Fase 1 / Sprint 3 · 5 puntos · Depende de: E3-S1, E4-S4
- Rust, `crates/supervisor`, `crates/scheduler`
- Patrón: Asynchronous Request-Reply
- Objetivo: que una suite de tests de 10 minutos no mantenga una sesión de LLM abierta.
- Alcance: lista de comandos "largos" por rol (`policies/long_tools.toml`); el PEP convierte la invocación en un job de background y devuelve al agente un `job_ref`; la corrida termina con handoff y estado `awaiting_tool`; al terminar el comando, un evento `tool.completed` con `exit_code` y un resumen extraído (fallos de tests ≤ 50 líneas) despierta al agente.
- Criterios de aceptación:
  - Dado `cargo test` marcado como largo, cuando el agente lo invoca, entonces la corrida termina en menos de 30 segundos con `awaiting_tool` y el comando sigue corriendo en el sandbox.
  - Dado el comando terminado, cuando se emite `tool.completed`, entonces el siguiente wake recibe en L2 el handoff y el resumen, nunca el log completo.
  - Dado el log completo, cuando se solicita, entonces está disponible por `trace_ref` y `rtk recall`.
- Fuera de alcance: cancelación cooperativa.

### E3-S5 · Captura de trazas
- Fase 1 / Sprint 2 · 3 puntos · Depende de: E3-S1
- Rust, `crates/supervisor`, `crates/store`
- Patrón: —
- Objetivo: poder reconstruir cualquier corrida después.
- Alcance: transcript completo (turnos, tool calls, salidas) a object store S3-compatible (MinIO en dev); redacción antes de escribir; retención configurable; `trace_ref` en `runs`; tope de tamaño con marcadores de truncado.
- Criterios de aceptación:
  - Dado un `run_id`, cuando se pide la traza, entonces se obtiene completa y redactada en menos de 2 segundos.
  - Dado una salida de 50 MB, cuando se captura, entonces se trunca al tope con un marcador y el tamaño original anotado.
- Fuera de alcance: búsqueda en trazas.

### E4 · Driver A: Claude Code headless

### E4-S1 · Puerto de ejecución, Bridge y fábrica de perfiles
- Fase 1 / Sprint 2 · 5 puntos · Depende de: E0-S3
- Rust, `crates/drivers`
- Patrón: Bridge (arnés × proveedor), Factory, Null Object
- Objetivo: que agregar un proveedor o un arnés no toque al otro, y que las combinaciones inválidas no existan en runtime.
- Alcance: `trait ExecutionPort`, `trait Harness`, `trait ProviderAdapter`, `Capabilities` con flags (`cache_ttl_1h`, `tool_search`, `context_editing`, `memory_tool`, `logprobs`, `prompt_cache_breakpoints`), `ProfileFactory` que construye desde `roles/*.toml` y rechaza combinaciones inválidas; features no soportadas resueltas con Null Object (no `if` dispersos).
- Criterios de aceptación:
  - Dado un perfil `subscription + own_loop`, cuando se carga la configuración, entonces falla en el arranque con un mensaje que nombra el perfil.
  - Dado un perfil `subscription`, cuando el tenant no es el interno, entonces la fábrica lo rechaza.
  - Dado un proveedor sin `cache_ttl_1h`, cuando el compilador de contexto consulta capacidades, entonces recibe `false` y no intenta marcar breakpoints de 1 hora.
- Fuera de alcance: implementación de arneses (E4-S2, E11-S1).

### E4-S2 · Arnés Claude Code CLI
- Fase 1 / Sprint 2 · 8 puntos · Depende de: E4-S1, E3-S1
- Rust, `crates/drivers`
- Patrón: Adapter con capa anticorrupción (stream-json → `Usage`), Template Method (ciclo de corrida)
- Objetivo: ejecutar Claude Code headless dentro del sandbox con nuestro prompt y nada del usuario.
- Alcance: lanzar `claude -p` con `--output-format stream-json`, `--system-prompt-file` (L0+L1) y `--append-system-prompt` (L2), `--setting-sources ""` más settings explícitos por archivo (hooks de RTK y PEP), `--allowedTools` mínimas por rol, `--mcp-config` con `--strict-mcp-config`, `--model`, `--max-turns`, `--resume <session>` cuando corresponda, modo de permisos sin prompts (el PEP es el hook); parsear eventos `assistant` (uso por turno: input, cache_creation, cache_read, output) y `result` (totales, `session_id`, `num_turns`); flags verificadas contra `claude --help` de la versión fijada (ver `docs/reference/claude-code-headless.md`).
- Criterios de aceptación:
  - Dado una tarea trivial, cuando termina, entonces la suma de `Usage` por turno coincide con los totales del evento `result` y ambos están en el ledger.
  - Dado un rol con prefijo objetivo ≤ 15k tokens, cuando corre el primer turno, entonces `input_tokens + cache_creation` del primer turno ≤ 15k (demuestra que no cargó settings ni skills del usuario).
  - Dado el hook de RTK en los settings explícitos, cuando el agente ejecuta un comando de shell, entonces pasa por RTK (E3-S3).
  - Dado `--max-turns` alcanzado, cuando termina, entonces la corrida cierra con handoff y estado `finished` con motivo `max_turns`.
- Fuera de alcance: Agent SDK (E19-S1).

### E4-S3 · Decoradores del puerto de ejecución
- Fase 1 / Sprint 3 · 5 puntos · Depende de: E4-S2, E5-S1
- Rust, `crates/drivers`
- Patrón: Decorator (cadena fija: medición → guarda de presupuesto → reintento/fallback)
- Objetivo: que lo transversal no viva dentro de cada arnés.
- Alcance: `MeteringDecorator` (asiento por turno, obligatorio, no se puede construir un perfil sin él), `BudgetGuardDecorator` (chequeo previo y aborto en el límite duro al terminar el turno en curso, guardando handoff), `RetryDecorator` (reintento solo entre wakes, fallback de perfil declarado en el rol).
- Criterios de aceptación:
  - Dado un perfil construido sin `MeteringDecorator`, cuando se compila, entonces no compila (el tipo lo exige).
  - Dado un rol a 99% del presupuesto duro, cuando el turno en curso lo supera, entonces la corrida termina en `aborted_budget` con handoff escrito y no empieza otro turno.
  - Dado un error 529 del proveedor, cuando ocurre a mitad de corrida, entonces la corrida termina con handoff y el reintento se programa como wake nuevo (nunca cambia de proveedor a mitad de corrida).
- Fuera de alcance: política de cache (E10).

### E4-S4 · Política resume vs handoff
- Fase 1 / Sprint 3 · 3 puntos · Depende de: E4-S2, E2-S6
- Rust, `crates/drivers`, `crates/context`
- Patrón: Memento
- Objetivo: reanudar solo cuando el cache está caliente; si no, sesión nueva con una nota de traspaso.
- Alcance: `Handoff` según `docs/ARCHITECTURE.md §8.4`, generado al cierre de cada corrida (por el modelo con un prompt mínimo o, si el modelo falla, por extracción determinista del transcript); decisión `resume` si misma tarea y último turno dentro del TTL vigente, si no `fresh + handoff`.
- Criterios de aceptación:
  - Dado un wake de la misma tarea 3 minutos después con TTL 5m, cuando se decide, entonces usa `--resume` y el primer turno muestra `cache_read > 0`.
  - Dado un wake 2 horas después, cuando se decide, entonces inicia sesión nueva y L2 contiene el handoff.
  - Dado cualquier handoff generado, cuando se cuenta, entonces tiene ≤ 2.000 tokens y cumple el schema.
- Fuera de alcance: compactación en sesión (E11-S4).

### E4-S5 · Adaptador de proveedor "suscripción" (uso interno)
- Fase 1 / Sprint 2 · 2 puntos · Depende de: E4-S1
- Rust, `crates/drivers`
- Patrón: Adapter
- Objetivo: usar la suscripción del usuario con la CLI sin romper las reglas de Anthropic ni quedarse a oscuras cuando se agota.
- Alcance: verificación del estado de login al arrancar el worker; clasificación del error de límite agotado; al agotarse, pausar el rol y notificar; prohibido fuera del tenant interno (E4-S1).
- Criterios de aceptación:
  - Dado un worker sin login, cuando arranca con un perfil `subscription`, entonces falla el health check con motivo claro.
  - Dado un error de límite de uso, cuando ocurre, entonces el rol pasa a `paused` con motivo `subscription_quota` y se emite notificación.
- Fuera de alcance: cualquier uso para terceros.

### E5 · Ledger y presupuestos

### E5-S1 · Uso canónico, precios versionados y tokens ponderados
- Fase 1 / Sprint 3 · 5 puntos · Depende de: E0-S3
- Rust, `crates/ledger`
- Patrón: Append-only ledger, Value Object
- Objetivo: una sola métrica comparable entre proveedores.
- Alcance: `Usage` canónico, tabla de precios en `policies/prices.toml` versionada por `git_sha`, fórmula de `docs/ARCHITECTURE.md §8.2`, `ledger_entries` inmutable con `price_version` congelado por asiento.
- Criterios de aceptación:
  - Dado un `Usage` (10k input, 5k cache_write_1h, 100k cache_read, 2k output) en un modelo con `r_out = 5`, cuando se calcula, entonces `weighted = 10000 + 10000 + 10000 + 10000 = 40000`.
  - Dado un cambio en `prices.toml`, cuando se recalculan reportes históricos, entonces los asientos anteriores conservan su `price_version` y su valor.
  - Dado un proveedor local, cuando registra uso, entonces `cost_micros = 0` y `weighted_tokens > 0`.
- Fuera de alcance: facturación.

### E5-S2 · Presupuestos jerárquicos
- Fase 1 / Sprint 3 · 5 puntos · Depende de: E5-S1, E2-S3
- Rust, `crates/ledger`, `crates/scheduler`
- Patrón: Token Bucket por período
- Objetivo: que el gasto tenga techo en cada nivel y que el techo se note antes de llegar.
- Alcance: `budgets` por tenant, objetivo, rol y procedimiento; períodos diario y mensual; aviso único al 80% por período; pausa dura al 100% (el scheduler no crea jobs y las corridas en curso terminan con handoff al cierre del turno); `akctl budget` muestra consumo y remanente.
- Criterios de aceptación:
  - Dado un rol al 100% de su presupuesto diario, cuando llega trabajo, entonces el job queda en `paused` con motivo `budget_hard` y se emite `budget.exhausted`.
  - Dado un rol que cruza el 80%, cuando ocurre, entonces se emite una sola notificación hasta el próximo período.
  - Dado un objetivo con presupuesto menor que el del rol, cuando se evalúa una corrida, entonces aplica el límite más restrictivo.
- Fuera de alcance: presupuestos por tenant externos (fase 4).

### E5-S3 · Circuit breaker
- Fase 1 / Sprint 3 · 5 puntos · Depende de: E5-S1, E2-S5
- Rust, `crates/ledger`, `crates/scheduler`
- Patrón: Circuit Breaker
- Objetivo: cortar el gasto cuando un agente da vueltas sin avanzar.
- Alcance: disparadores por issue y por rol: N corridas sin cambio de estado, N fallos consecutivos, `weighted_tokens` de una corrida > 3 × p95 móvil del rol; estado `paused` con motivo; reset manual por `akctl` o Slack con auditoría; umbrales en `roles/*.toml`.
- Criterios de aceptación:
  - Dado 3 corridas seguidas de un issue sin cambio de estado (N=3), cuando termina la tercera, entonces el issue pasa a `paused` con motivo `no_progress` y se notifica.
  - Dado una corrida con tokens 4× el p95 del rol, cuando se registra, entonces el rol pasa a `paused` con motivo `token_spike`.
  - Dado un reset manual, cuando se ejecuta, entonces queda un evento `breaker.reset` con el actor y el issue vuelve a `queued`.
- Fuera de alcance: breaker adaptativo.

### E5-S4 · Métricas de eficiencia y digest
- Fase 1 / Sprint 3 · 3 puntos · Depende de: E5-S1, E7-S3
- Rust, `crates/ledger`, `crates/api`
- Patrón: CQRS (vistas materializadas)
- Objetivo: ver cada día si el ahorro es real.
- Alcance: vistas `weighted_tokens_per_delivered_issue{role}`, `cache_hit_ratio{role}`, `wakes_idle_total`, `rtk_bytes_saved_total`, `runs_without_progress{role}`; `akctl stats`; digest diario a Slack con esas cifras (plantilla, sin LLM).
- Criterios de aceptación:
  - Dado un día con 10 issues entregados y 4M de tokens ponderados, cuando se consulta `akctl stats --period day`, entonces muestra 400k por issue.
  - Dado el digest diario, cuando se envía, entonces el ledger no registra ningún asiento atribuido al canal.
- Fuera de alcance: dashboard (E16).

### E6 · Políticas, aprobaciones y broker

### E6-S1 · Clasificador de riesgo
- Fase 1 / Sprint 3 · 5 puntos · Depende de: E0-S3
- Rust, `crates/policy`
- Patrón: Specification (reglas componibles), tabla de decisión
- Objetivo: saber en código, antes de ejecutar, si una acción es R0, R1, R2 o R3.
- Alcance: clasificación de intents (comando de shell parseado, verbos de kubectl, APIs de IAM y secretos de AWS/GCP/Azure, operaciones de git, aserciones sobre `terraform plan` en JSON); `policies/risk.toml` con la lista de recursos con estado; desconocido → R2; `policies/risk_cases.toml` con ≥ 50 casos para tests table-driven.
- Criterios de aceptación:
  - Dado `aws iam create-policy`, cuando se clasifica, entonces es R3 con motivo `iam`.
  - Dado `git push --force origin main`, cuando se clasifica, entonces es R3 con motivo `data_destruction`.
  - Dado un `terraform plan` que destruye un `aws_instance` y crea otro, cuando se clasifica, entonces es R2; si destruye un `aws_db_instance` o un `aws_s3_bucket`, entonces es R3.
  - Dado un comando que ninguna regla reconoce, cuando se clasifica, entonces es R2 y se registra `risk.unknown` para revisión.
- Fuera de alcance: clasificación por LLM.

### E6-S2 · Motor de políticas con Cedar
- Fase 1 / Sprint 3 · 5 puntos · Depende de: E6-S1
- Rust, `crates/policy` (cedar-policy)
- Patrón: PDP (Policy Decision Point)
- Objetivo: que quién puede hacer qué, dónde y con qué aprobación sea declarativo, versionado y testeable.
- Alcance: entidades `Role`, `Env`, `Action`, `Resource`, contexto `{risk, approval_id, tenant}`; políticas en `policies/*.cedar`; fixtures de autorización en `policies/tests/`; decisión registrada como evento `policy.decided`; `policy_versions` con el `git_sha` cargado.
- Criterios de aceptación:
  - Dado una acción R3 sin `approval_id`, cuando se evalúa, entonces `Deny` con motivo `approval_required`.
  - Dado una acción R2 en prod por un rol con permiso, cuando se evalúa, entonces `Allow` con la obligación `verifiers=[canary]`.
  - Dado cada fixture en `policies/tests/`, cuando corre CI, entonces la decisión coincide con la esperada.
  - Dado un cambio en `policies/`, cuando se abre el PR, entonces CODEOWNERS exige revisión humana (E0-S1).
- Fuera de alcance: UI de políticas.

### E6-S3 · Saga de aprobación
- Fase 1 / Sprint 3 · 8 puntos · Depende de: E6-S2, E7-S2, E0-S3
- Rust, `crates/policy`, `crates/scheduler`
- Patrón: Process Manager / Saga con estado persistido
- Objetivo: que una acción R3 espere a un humano sin gastar tokens y sin poder saltarse el control.
- Alcance: `approval_request` emitido por el PEP con `artifact_hash` (hash del plan, del diff o del comando normalizado); la corrida termina con handoff; tarjeta al canal; decisión humana autenticada; timeout configurable → `expired`, que equivale a un rechazo (nunca aprobación tácita); `superseded` si cambia el hash; al aprobar, el broker emite credencial atada a `approval_id` y el scheduler programa el wake en frío.
- Criterios de aceptación:
  - Dado un `approval_request`, cuando se crea, entonces la corrida ya terminó y `runs.state == finished` con `handoff` escrito.
  - Dado una aprobación vigente y un plan cuyo hash cambió, cuando el agente intenta aplicar, entonces el PEP bloquea y la aprobación pasa a `superseded`.
  - Dado una solicitud sin respuesta tras el timeout, cuando vence, entonces pasa a `expired` (equivale a rechazo; ver `docs/ARCHITECTURE.md §6`) y el issue a `blocked`.
  - Dado un intento de aprobación desde una identidad no autorizada o desde un agente, cuando llega, entonces se rechaza y queda auditado.
  - Dado el usuario de base de datos de la app, cuando intenta crear o revocar una API key (en particular con scope `approve`), entonces Postgres lo rechaza: las keys se gestionan solo desde un rol administrativo propio (QA de E9-S1, ADR-0021).
  - Dado el usuario de base de datos de la app, cuando registra una aprobación o un rechazo con el `key_id` (o el prefijo, el owner o el `secret_sha256`) de la key de un humano pero sin el secreto de esa key, entonces Postgres lo rechaza (42501): la función de decisión recibe el secreto del request, lo verifica en la base con comparación de tiempo constante y toma al humano del `owner` de la key, nunca de un parámetro (misma garantía que `reopen_issue_with_key`, QA de E9-S2, ADR-0024).
- Fuera de alcance: aprobaciones multi-firma.

### E6-S4 · Broker de credenciales
- Fase 1 / Sprint 3 · 8 puntos · Depende de: E6-S2
- Rust, `crates/broker` (octocrab, aws-sdk-sts, kube)
- Patrón: Object-capability, Factory por tipo de credencial
- Objetivo: que cada corrida tenga solo las credenciales que su política permite, por el tiempo que dura.
- Alcance: GitHub App (token de instalación con permisos por repo), AWS `AssumeRole` con session policy por corrida (15–60 min), Kubernetes `TokenRequest` sobre ServiceAccount por rol; `credentials_issued` sin el secreto; credenciales R3 solo con `approval_id` aprobado y vigente; scope derivado de la política, no del pedido del agente.
- Criterios de aceptación:
  - Dado un rol con acceso al repo A, cuando intenta escribir en el repo B con el token emitido, entonces GitHub responde 403.
  - Dado una corrida de 30 minutos máximos, cuando se emite una credencial AWS, entonces su expiración es ≤ 30 minutos.
  - Dado una solicitud de credencial R3 sin aprobación, cuando llega al broker, entonces se rechaza y se registra `broker.denied`.
  - Dado una emisión, cuando se registra, entonces `credentials_issued` no contiene el secreto (test que busca el valor).
- Fuera de alcance: Huawei Cloud, GCP (se agregan como adaptadores cuando haya un rol que los use).

### E6-S5 · PEP en el sandbox
- Fase 1 / Sprint 3 · 5 puntos · Depende de: E6-S1, E6-S2, E4-S2, E9-S2
- Rust, `crates/cli` (`akctl policy check`), `crates/drivers`
- Patrón: PEP (Policy Enforcement Point), Interceptor
- Objetivo: que un agente no pueda ejecutar una acción R3 sin aprobación, aunque lo intente.
- Alcance: para el arnés CLI, hook PreToolUse que ejecuta `akctl policy check --tool <tool> --input <json>` (local, determinista, < 100 ms) y bloquea con mensaje accionable; para el loop propio, interceptor en el ejecutor de tools; al bloquear, el PEP crea el `approval_request` automáticamente y la corrida termina con handoff.
- Criterios de aceptación:
  - Dado un agente en el arnés CLI que invoca `aws iam create-policy`, cuando el hook corre, entonces la tool no se ejecuta, el agente recibe el motivo y existe un `approval_request` con el comando normalizado.
  - Dado un comando R1 en no-prod, cuando el hook corre, entonces permite en menos de 100 ms.
  - Dado una aprobación vigente con el hash correcto, cuando el mismo comando vuelve a correr, entonces permite y registra `policy.decided` con el `approval_id`.
- Fuera de alcance: enforcement a nivel de red o de syscalls.

### E7 · Canal Slack

### E7-S1 · Adaptador Slack con Socket Mode
- Fase 1 / Sprint 3 · 5 puntos · Depende de: E9-S1
- Rust, `crates/channels-slack` (slack-morphism)
- Patrón: Adapter, Anti-corruption layer
- Objetivo: hablar con Slack sin exponer un endpoint público.
- Alcance: Socket Mode, lista de aprobadores autorizados por `user_id` en `policies/approvers.toml`, mapeo hilo↔issue persistido, reconexión automática.
- Criterios de aceptación:
  - Dado el worker de Slack, cuando arranca, entonces se conecta por Socket Mode sin configurar ninguna URL pública.
  - Dado un usuario fuera de la lista, cuando pulsa "Aprobar", entonces recibe un mensaje de no autorizado y la aprobación no cambia.
  - Dado un issue con hilo asociado, cuando se publica una actualización, entonces va al hilo y no al canal.
- Fuera de alcance: Teams (E12-S3).

### E7-S2 · Tarjetas de aprobación R3
- Fase 1 / Sprint 3 · 5 puntos · Depende de: E7-S1, E6-S3
- Rust, `crates/channels-slack`
- Patrón: Template (Block Kit), Command
- Objetivo: que una aprobación se decida en segundos con la información justa y sin tokens.
- Alcance: tarjeta construida de forma determinista desde el `approval_request` (acción, entorno, motivo de riesgo, estadísticas del plan o del diff, rollback declarado, expiración); botones Aprobar, Rechazar, Pedir cambios; confirmación tipeada (nombre del recurso) para destrucción de datos; la tarjeta se actualiza con el estado final.
- Criterios de aceptación:
  - Dado un `approval_request` por `terraform destroy` de una base de datos, cuando se renderiza, entonces muestra el recurso, el motivo R3 y exige tipear el nombre del recurso para aprobar.
  - Dado un botón pulsado por un aprobador autorizado, cuando llega la interacción, entonces la decisión queda registrada en menos de 2 segundos y la tarjeta cambia a su estado final.
  - Dado la construcción de la tarjeta, cuando se audita el ledger, entonces no hay asientos asociados.
- Fuera de alcance: modales de edición.

### E7-S3 · Notificaciones y digest
- Fase 1 / Sprint 3 · 3 puntos · Depende de: E7-S1
- Rust, `crates/channels-slack`
- Patrón: Template, Aggregator
- Objetivo: tiempo real solo para lo que lo merece.
- Alcance: tiempo real para incidentes, aprobaciones y breakers; digest configurable (hora/día) para el resto; plantillas desde datos estructurados; sin LLM.
- Criterios de aceptación:
  - Dado 40 eventos de baja prioridad en una hora, cuando cierra la ventana, entonces se envía un solo mensaje de digest.
  - Dado un `breaker.tripped`, cuando ocurre, entonces el mensaje sale en menos de 5 segundos.
- Fuera de alcance: preferencias por usuario.

### E7-S4 · Comandos y texto libre
- Fase 1 / Sprint 4 · 3 puntos · Depende de: E7-S1, E9-S1
- Rust, `crates/channels-slack`
- Patrón: Command
- Objetivo: operar la plataforma desde Slack sin despertar a ningún modelo.
- Alcance: `/ak status`, `/ak pause <rol|issue>`, `/ak resume`, `/ak budget`, `/ak breaker reset`, resueltos contra la API con autorización; texto libre en un hilo asociado a un issue se convierte en evento `comment.human` que entra al coalescing.
- Criterios de aceptación:
  - Dado `/ak pause rol:devops`, cuando lo ejecuta un operador autorizado, entonces el rol queda pausado y el ledger no registra tokens.
  - Dado un texto libre en un hilo asociado, cuando llega, entonces se crea `comment.human` y el wake respeta la ventana del rol salvo que sea mención directa.
  - Dado un texto libre fuera de hilos asociados, cuando llega, entonces se ignora y se registra.
- Fuera de alcance: chat conversacional con agentes.

### E8 · Verificadores y objetivos

### E8-S1 · Framework de verificadores
- Fase 1 / Sprint 4 · 8 puntos · Depende de: E3-S1, E6-S1
- Rust, `crates/verifiers`
- Patrón: Composite, Specification
- Objetivo: que "terminado" lo decida código, no el agente.
- Alcance: `trait Verifier` con veredicto estructurado; verificadores iniciales: estado de CI (GitHub), tests en sandbox, política de diff (rutas prohibidas, tamaño máximo), lint, aserciones sobre `terraform plan` JSON, `kubectl --dry-run=server`; composición por rol y clase de riesgo en `roles/*.toml`; fallo bloquea `done` y reencola con el veredicto en L2.
- Criterios de aceptación:
  - Dado un PR con CI en rojo, cuando se verifica, entonces el veredicto es `fail` con la lista de checks fallidos y el issue vuelve a `queued`.
  - Dado un diff que toca `infra/prod/`, cuando el rol no lo permite, entonces `fail` con motivo `forbidden_path`.
  - Dado todos los verificadores en verde, cuando se evalúa, entonces el issue pasa a `done` y se emite `issue.done`.
- Fuera de alcance: canary (E8-S2).

### E8-S2 · Canary y rollback automático (R2)
- Fase 1 / Sprint 4 · 8 puntos · Depende de: E8-S1, E6-S2
- Rust, `crates/verifiers`
- Patrón: Strategy (por plataforma de deploy), Circuit Breaker
- Objetivo: que un cambio en producción se revierta solo si falla, sin humanos.
- Alcance: estrategia inicial para Kubernetes (rollout con `kubectl rollout status` y ventana de observación), probes de salud y consulta de SLO en Prometheus durante la ventana, rollback automático (`rollout undo`) y evento `deploy.rolled_back` con el motivo; registro de cada deploy en el modelo del mundo.
- Criterios de aceptación:
  - Dado un deploy que eleva la tasa de errores por encima del umbral durante la ventana, cuando se detecta, entonces se ejecuta rollback y el issue vuelve a `queued` con el veredicto.
  - Dado un deploy sano, cuando termina la ventana, entonces el verificador devuelve `pass` y se registra `deploy.healthy`.
  - Dado un rollback, cuando ocurre, entonces no hay ninguna aprobación humana involucrada.
- Fuera de alcance: blue/green, deploys fuera de Kubernetes.

### E8-S3 · Objetivos y key results
- Fase 1 / Sprint 4 · 5 puntos · Depende de: E0-S3, E9-S1
- Rust, `crates/domain`, `crates/store`, `crates/api`
- Patrón: —
- Objetivo: que cada agente trabaje contra algo medible y que el progreso lo calcule código.
- Alcance: tablas `objectives` y `key_results`; fuentes de métrica: verificador, consulta Prometheus, consulta a la forja (PRs mergeados, issues cerrados); recomputación determinista del progreso tras cada corrida y cada hora; detección de estancamiento (sin progreso en K corridas o T días) → evento `objective.stalled` y notificación; cierre automático cuando todos los KR se cumplen.
- Criterios de aceptación:
  - Dado un KR `p95_latency_ms < 300` con fuente Prometheus, cuando se recomputa, entonces `current` refleja la consulta y `met` se calcula en código.
  - Dado un objetivo sin progreso en 5 corridas, cuando se evalúa, entonces emite `objective.stalled` y se notifica; no se crea ninguna corrida adicional por este motivo.
  - Dado todos los KR cumplidos, cuando se recomputa, entonces el objetivo pasa a `done` y emite `objective.done`.
- Fuera de alcance: OKR jerárquicos.

### E8-S4 · Planificación por objetivo
- Fase 1 / Sprint 4 · 5 puntos · Depende de: E8-S3, E4-S2
- Rust, `crates/scheduler`, `roles/planner.toml`
- Patrón: Strategy (modelo grande solo aquí), Structured Output
- Objetivo: convertir un objetivo en issues con criterios de aceptación una sola vez, no en cada wake.
- Alcance: rol `planner` con salida estructurada validada por schema (`issues[] { title, body, acceptance, role, risk_hint, depends_on }`); tope de issues por objetivo; replanificación solo ante `objective.stalled`, cambio de KR o cierre de todos los issues sin cumplir KR; tokens atribuidos al objetivo.
- Criterios de aceptación:
  - Dado un objetivo nuevo, cuando se planifica, entonces se crean ≤ N issues válidos contra el schema y el ledger atribuye la corrida al objetivo.
  - Dado un objetivo en curso sin eventos de disparo, cuando pasan 7 días, entonces no hay ninguna corrida de planificación (test con reloj simulado).
  - Dado una salida que no cumple el schema, cuando se valida, entonces se reintenta una vez con el error en L2 y luego se marca `planning.failed`.
- Fuera de alcance: planificación continua.

### E8-S5 · Cierre autónomo y merge
- Fase 1 / Sprint 4 · 3 puntos · Depende de: E8-S1, E6-S2
- Rust, `crates/verifiers`, `crates/policy`
- Patrón: Specification
- Objetivo: que un agente pueda mergear y cerrar sin humanos cuando la política lo permite.
- Alcance: política de merge por repo y entorno (`policies/merge.cedar`): verificadores en verde + revisión por un agente de otro rol (opcional) → merge por el agente; el cierre del issue requiere merge confirmado por evento de la forja, no por el agente.
- Criterios de aceptación:
  - Dado un PR con verificadores en verde y política de auto-merge, cuando el agente mergea, entonces el issue pasa a `done` solo cuando llega `pull_request.merged` desde GitHub.
  - Dado un PR que toca rutas marcadas `human_review`, cuando se evalúa, entonces el merge queda bloqueado hasta revisión humana (esto es política, no R3).
- Fuera de alcance: —

### E9 · API y CLI

### E9-S1 · API con OpenAPI
- Fase 1 / Sprint 2 · 8 puntos · Depende de: E0-S2, E0-S3
- Rust, `crates/api` (axum, utoipa)
- Patrón: Hexagonal (puerto primario), DTOs separados del dominio
- Objetivo: un contrato único para UI, canales, CLI y el adaptador de Teams.
- Alcance: recursos `issues`, `runs`, `objectives`, `key_results`, `ledger`, `approvals`, `policies`, `roles`, `events`; auth por API key con scopes (`read`, `operate`, `approve`); `docs/openapi.json` generado y versionado; 401/403/404 distinguidos; paginación por cursor.
- Criterios de aceptación:
  - Dado una escritura sin `Authorization`, cuando llega, entonces responde 401 (nunca 404).
  - Dado una key con scope `read`, cuando intenta aprobar, entonces responde 403.
  - Dado el repo, cuando corre CI, entonces `docs/openapi.json` coincide con el generado (falla si está desactualizado).
  - Dado un cliente generado desde el OpenAPI, cuando corre el test de contrato, entonces todos los endpoints responden según el schema.
- Fuera de alcance: OIDC (fase 4).

### E9-S2 · CLI `akctl`
- Fase 1 / Sprint 2 · 5 puntos · Depende de: E9-S1
- Rust, `crates/cli`
- Patrón: Command
- Objetivo: operar todo desde la terminal y dar al PEP un ejecutable local.
- Alcance: `status`, `issues`, `runs`, `stats`, `budget`, `approve/reject` (con auth), `pause/resume`, `breaker reset`, `policy check` (local, sin red: carga `policies/` del disco), `events replay`; salida `--json`.
- Criterios de aceptación:
  - Dado cada subcomando, cuando corre el test de integración, entonces cubre el camino feliz y el de error con el código de salida correcto.
  - Dado `akctl policy check --tool Bash --input '{"command":"aws iam create-policy ..."}'`, cuando corre sin red, entonces responde `deny R3 approval_required` en menos de 100 ms.
- Fuera de alcance: autocompletado.

### E9-S3 · Gate del MVP y dogfooding
- Fase 1 / Sprint 4 · 5 puntos · Depende de: todas las E1–E8
- Operación; resultados en `docs/evals/mvp-gate.md`
- Patrón: —
- Objetivo: decidir con datos si se sigue a la fase 2.
- Alcance: 3–4 roles (devops, backend, sre, planner) sobre repos reales en no-prod durante dos semanas; comparar contra `docs/evals/baseline.md`.
- Criterios de aceptación:
  - Dado las dos semanas, cuando se calcula, entonces los tokens ponderados por issue entregado son ≤ 50% del baseline con tasa de éxito igual o mayor.
  - Dado el período, cuando se revisan métricas, entonces `wakes_idle_total == 0` y no hubo contenedores huérfanos.
  - Dado el reporte, cuando se cierra el sprint, entonces `docs/ROADMAP.md` registra go/no-go y las desviaciones.
- Fuera de alcance: —

---

## Fase 2 · Ahorro de contexto y proveedores

### E10 · Compilador de contexto

### E10-S1 · Compilador por capas
- Fase 2 / Sprint 5 · 8 puntos · Depende de: E4-S2, E4-S1
- Rust, `crates/context`
- Patrón: Builder, Chain of Responsibility (proveedores de secciones compiten por presupuesto), Strategy (render por proveedor)
- Objetivo: un prefijo chico, estable por rol y con los breakpoints de cache donde el proveedor los soporta.
- Alcance: capas L0/L1/L2 según `docs/ARCHITECTURE.md §9.1`; presupuesto de tokens por capa en `roles/*.toml`; conteo con `count_tokens` de Anthropic y `tiktoken-rs` para OpenAI-compatible; `l0_hash` registrado en `runs`; render con breakpoints para Anthropic y prefijo estable plano para el resto.
- Criterios de aceptación:
  - Dado dos agentes del mismo rol en proyectos distintos, cuando se compila L0, entonces los bytes son idénticos (mismo hash).
  - Dado los roles por defecto, cuando se compila L0+L1, entonces el total es ≤ 15k tokens.
  - Dado un proveedor sin breakpoints, cuando se renderiza, entonces no se emiten marcas de cache y el orden de secciones es el mismo.
  - Dado un proveedor de sección que excede su presupuesto, cuando se compila, entonces se recorta por prioridad declarada y se registra qué quedó fuera.
- Fuera de alcance: optimización automática de presupuestos.

### E10-S2 · Skills por divulgación progresiva
- Fase 2 / Sprint 5 · 5 puntos · Depende de: E10-S1
- Rust, `crates/context`, `roles/`
- Patrón: Lazy loading
- Objetivo: pagar los metadatos de las skills en cada turno y los cuerpos solo cuando se usan.
- Alcance: set de skills fijo por rol; metadatos (nombre y descripción) en L0; cuerpos bajo demanda (Skill tool en la CLI; tool `load_skill` en el loop propio); regla de promoción: una skill usada en > 80% de las corridas del rol en 30 días pasa a L0 (cambio por PR en `roles/`).
- Criterios de aceptación:
  - Dado un rol con 8 skills, cuando se compila L0, entonces los metadatos suman ≤ 1k tokens y ningún cuerpo está en el prefijo.
  - Dado el ledger de 30 días, cuando corre `akctl skills promote --dry-run`, entonces lista las skills que cumplen la regla.
- Fuera de alcance: descarga de skills dentro de una sesión (no existe; se resuelve con wake nuevo).

### E10-S3 · Tools diferidas
- Fase 2 / Sprint 5 · 5 puntos · Depende de: E10-S1, E11-S1
- Rust, `crates/context`, `crates/drivers`
- Patrón: Capability check, Null Object
- Objetivo: no pagar los schemas de 40 tools cuando el agente va a usar 4.
- Alcance: loop propio con tool search y `defer_loading` donde el proveedor lo soporte; arnés CLI con `--allowedTools` mínimas y MCP solo vía `--strict-mcp-config` por rol; límite de tokens de definiciones de tools en L0 por rol.
- Criterios de aceptación:
  - Dado un rol con 30 tools disponibles, cuando se compila L0 para un proveedor con tool search, entonces las definiciones cargadas de inicio son ≤ 5 y el resto son diferidas.
  - Dado un proveedor sin tool search, cuando se compila, entonces se aplica el subconjunto fijo del rol y se registra la diferencia de tokens.
- Fuera de alcance: selección dinámica de tools por tarea.

### E10-S4 · Diagnóstico de cache
- Fase 2 / Sprint 5 · 3 puntos · Depende de: E10-S1, E5-S4
- Rust, `crates/context`, `crates/ledger`
- Patrón: —
- Objetivo: saber en qué byte se rompió el prefijo cuando el cache deja de pegar.
- Alcance: comparación de prefijos consecutivos por rol (diff local hasta el primer byte distinto); uso del diagnóstico de cache de la API de Anthropic cuando esté disponible para el perfil; alerta cuando `cache_hit_ratio{role}` baja del umbral del rol.
- Criterios de aceptación:
  - Dado una deriva inyectada en L0 (un timestamp), cuando corren dos corridas, entonces el diagnóstico reporta el offset del primer byte distinto y la sección responsable.
  - Dado un rol con ratio bajo el umbral durante 3 corridas, cuando se evalúa, entonces se emite `cache.degraded{role}`.
- Fuera de alcance: reparación automática.

### E10-S5 · Memoria y handoff como archivos
- Fase 2 / Sprint 5 · 3 puntos · Depende de: E4-S4, E3-S1
- Rust, `crates/context`, `crates/supervisor`
- Patrón: Memento, Just-in-time retrieval
- Objetivo: que la memoria se lea cuando hace falta, no en cada prefijo.
- Alcance: directorio de memoria por rol y proyecto montado en el sandbox (lectura y escritura); L2 lleva solo un puntero y el índice (≤ 300 tokens); el handoff se persiste como archivo y como columna.
- Criterios de aceptación:
  - Dado una corrida, cuando se inspecciona el prefijo, entonces el contenido de memoria no está en L0 ni L1 y L2 solo contiene el índice.
  - Dado una escritura de memoria por el agente, cuando termina la corrida, entonces el archivo persiste para el siguiente wake del mismo rol y proyecto.
- Fuera de alcance: memoria compartida entre roles.

### E10-S6 · Integración con Graphify
- Fase 2 / Sprint 6 · 5 puntos · Depende de: E10-S1, E12-S5
- Rust, `crates/context` (invoca el CLI de Graphify en el sandbox)
- Patrón: Adapter (CLI externo), Feature flag por rol
- Objetivo: que los roles que navegan código arranquen sabiendo dónde mirar.
- Alcance: reconstrucción del grafo al evento `pull_request.merged` (solo código, sin LLM); `graphify query "<título del issue>" --budget 1500` en la compilación de L2; detección de grafo desactualizado por `commit_sha`; flag por rol para el A/B (E13-S2).
- Criterios de aceptación:
  - Dado un issue de un rol con el flag activo, cuando se compila L2, entonces incluye un subgrafo de ≤ 1.5k tokens.
  - Dado un grafo construido sobre un commit anterior al HEAD, cuando se compila, entonces se marca `stale` y se omite o se reconstruye según configuración.
  - Dado un rol sin el flag, cuando se compila, entonces no se invoca Graphify.
- Fuera de alcance: docs, PDFs e imágenes en el grafo.

### E11 · Driver B y router

### E11-S1 · Arnés de loop propio
- Fase 2 / Sprint 5 · 13 puntos · Depende de: E4-S1, E4-S3, E3-S1
- Rust, `crates/drivers` (reqwest, aws-sdk-bedrockruntime)
- Patrón: Bridge (implementación), Template Method, Adapter por proveedor
- Objetivo: control total del prompt, los breakpoints y las tools con cualquier proveedor.
- Alcance: cliente de Messages API (Anthropic, Foundry Anthropic-compatible, Vertex), Bedrock (payload Anthropic vía `InvokeModel`/`Converse`), OpenAI-compatible (`chat/completions`); streaming; ejecución de tools a través del supervisor con el interceptor del PEP (E6-S5); normalización de uso por proveedor; `Capabilities` reales por adaptador.
- Criterios de aceptación:
  - Dado la misma tarea con tools, cuando corre en Anthropic API, Bedrock y un OpenAI-compatible, entonces las tools se invocan con la misma semántica y el resultado pasa los mismos verificadores.
  - Dado cada proveedor, cuando termina una corrida, entonces el `Usage` canónico está completo (campos de cache en 0 si el proveedor no los reporta) y `price_version` registrado.
  - Dado un proveedor con breakpoints, cuando corre el segundo turno, entonces `cache_read > 0`.
- Fuera de alcance: Agent SDK.

### E11-S2 · Router de modelos
- Fase 2 / Sprint 6 · 5 puntos · Depende de: E11-S1, E4-S3
- Rust, `crates/drivers`, `crates/scheduler`
- Patrón: Strategy (reglas estáticas en v1)
- Objetivo: usar el modelo más barato que resuelve cada tipo de trabajo.
- Alcance: tabla por tipo de trabajo según `docs/ARCHITECTURE.md §9.3` en `policies/routing_models.toml`; escalación tras N fallos o riesgo alto; overrides por rol; failover solo entre wakes; decisión registrada en `runs.profile` con motivo.
- Criterios de aceptación:
  - Dado una tarea de handoff, cuando se enruta, entonces usa el modelo pequeño del perfil.
  - Dado un issue con 2 fallos seguidos (N=2), cuando se reencola, entonces el siguiente wake usa el modelo grande y el motivo queda registrado.
  - Dado un fallo de proveedor a mitad de corrida, cuando se reintenta, entonces el cambio de proveedor ocurre en un wake nuevo (test que verifica que no hay dos proveedores en la misma corrida).
- Fuera de alcance: optimizador estadístico (E15).

### E11-S3 · Proveedor local
- Fase 2 / Sprint 6 · 3 puntos · Depende de: E11-S1
- Rust, `crates/drivers`
- Patrón: Adapter
- Objetivo: correr roles baratos sin costo por token.
- Alcance: Ollama, LM Studio o llama.cpp vía endpoint Anthropic-compatible u OpenAI-compatible; guardia de tamaño de contexto (el prefijo debe caber con margen en la ventana configurada); costo 0 con tokens medidos.
- Criterios de aceptación:
  - Dado un modelo local con ventana de 32k, cuando el prefijo compilado supera el 50%, entonces el perfil se rechaza para esa tarea con motivo `context_too_small`.
  - Dado una corrida local, cuando termina, entonces el ledger muestra `cost_micros = 0` y `weighted_tokens > 0`.
- Fuera de alcance: persistencia de KV cache.

### E11-S4 · Compactación en el loop propio
- Fase 2 / Sprint 6 · 5 puntos · Depende de: E11-S1
- Rust, `crates/drivers`
- Patrón: Strategy
- Objetivo: que una corrida larga no se salga de la ventana ni relea basura.
- Alcance: limpieza en bloque de resultados viejos de tools al superar un umbral (invalidando el cache una vez, no por turno); uso de context editing de la API donde exista; handoff siempre preservado; tokens antes y después registrados.
- Criterios de aceptación:
  - Dado una corrida que supera el umbral, cuando se compacta, entonces ocurre una sola compactación por tramo y el turno siguiente sigue dentro de la ventana.
  - Dado una compactación, cuando se registra, entonces el ledger tiene `tokens_before` y `tokens_after`.
- Fuera de alcance: resúmenes por LLM de lo compactado.

### E12 · Integraciones de fase 2

### E12-S1 · GitLab
- Fase 2 / Sprint 6 · 5 puntos · Depende de: E1-S2, E6-S4
- Rust, `crates/ingress`, `crates/broker` (crate gitlab)
- Patrón: Message Translator, Adapter de forja
- Objetivo: paridad con GitHub sobre el mismo modelo canónico.
- Alcance: webhooks con token secreto, normalización de MR, pipeline, notes, deployments; tokens de proyecto o grupo con expiración desde el broker; mismo `CanonicalEvent`.
- Criterios de aceptación:
  - Dado cada fixture de GitLab, cuando se normaliza, entonces produce el mismo `kind` que su equivalente en GitHub.
  - Dado un pipeline fallido, cuando se procesa, entonces dispara el mismo flujo que `check_suite.completed` fallido (test de paridad).
- Fuera de alcance: GitLab self-managed con configuraciones especiales.

### E12-S2 · Enriquecimiento de incidentes
- Fase 2 / Sprint 6 · 8 puntos · Depende de: E1-S3, E12-S5
- Rust, `crates/rules`
- Patrón: Content Enricher
- Objetivo: que el agente de SRE reciba un paquete de pocos miles de tokens y no explore a ciegas.
- Alcance: `IncidentPackage` según `docs/ARCHITECTURE.md §8.5`: deploys recientes y commits desde el último deploy sano (modelo del mundo), snapshot de métricas (Prometheus range query), errores de log deduplicados (Loki o CloudWatch), incidentes relacionados por fingerprint, puntero a runbook; todo determinista.
- Criterios de aceptación:
  - Dado una alerta `critical`, cuando se construye el paquete, entonces tiene ≤ 4k tokens, se construye en < 10 s y el ledger no registra tokens por construirlo.
  - Dado 500 líneas de error repetidas, cuando se deduplican, entonces quedan ≤ 50 con contadores.
- Fuera de alcance: hipótesis de causa raíz (eso lo hace el agente).

### E12-S3 · Adaptador de Teams
- Fase 2 / Sprint 6 · 8 puntos · Depende de: E9-S1, E7-S2
- Python 3.12, `python/teams-adapter` (Microsoft 365 Agents SDK, pydantic, pyright estricto). Motivo: el SDK oficial no existe en Rust.
- Patrón: Adapter, cliente generado desde OpenAPI
- Objetivo: las mismas tarjetas y comandos que Slack, en Teams.
- Alcance: registro del bot en Azure, Adaptive Cards con `Action.Execute` para aprobaciones (sin modales: "pedir cambios" como campo de la tarjeta), mapeo hilo↔issue, comandos; el adaptador solo habla con la API Rust; contenedor propio.
- Criterios de aceptación:
  - Dado un `approval_request`, cuando se envía a Teams, entonces la tarjeta muestra los mismos campos que en Slack y la decisión llega a la API con la identidad del aprobador.
  - Dado el paquete Python, cuando corre CI, entonces `pyright --strict` y los tests de contrato contra `docs/openapi.json` pasan.
  - Dado el repo, cuando se audita, entonces no hay Python fuera de `python/`.
- Fuera de alcance: WhatsApp.

### E12-S4 · Hooks salientes
- Fase 2 / Sprint 6 · 3 puntos · Depende de: E1-S5
- Rust, `crates/api`
- Patrón: Transactional Outbox, Retry con DLQ
- Objetivo: que otros sistemas reaccionen a la plataforma.
- Alcance: suscripciones a `issue.*`, `run.*`, `approval.*`, `objective.*`; firma HMAC; reintentos con backoff; dead-letter inspeccionable con `akctl hooks dlq`.
- Criterios de aceptación:
  - Dado un receptor caído, cuando vuelve, entonces recibe los eventos pendientes en orden y cada uno con firma verificable.
  - Dado un receptor que falla 10 veces, cuando se agotan los reintentos, entonces el evento va a la DLQ y `akctl hooks dlq` lo muestra.
- Fuera de alcance: UI de suscripciones.

### E12-S5 · Modelo del mundo v1
- Fase 2 / Sprint 5 · 8 puntos · Depende de: E1-S2, E1-S3, E8-S2
- Rust, `crates/worldmodel`
- Patrón: CQRS read model (proyección reconstruible)
- Objetivo: un grafo tipado que los agentes consultan y alimentan, sin conversar entre ellos.
- Alcance: nodos `service`, `repo`, `env`, `deploy`, `incident`, `decision`, `procedure`; aristas tipadas; proyección desde `events` (reconstruible desde cero); API de consulta (vecindario, último deploy sano de un servicio, incidentes relacionados); tool `world.query` y `world.assert` para agentes (hechos tipados, validados).
- Criterios de aceptación:
  - Dado el event log, cuando se reconstruye la proyección desde cero, entonces el grafo resultante es idéntico al incremental (hash).
  - Dado un servicio con 50 deploys, cuando se consulta el último sano, entonces responde en < 50 ms.
  - Dado un `world.assert` con un hecho que no cumple el schema, cuando llega, entonces se rechaza y se registra.
- Fuera de alcance: inferencia sobre el grafo.

### E13 · Evals

### E13-S1 · Harness de evals
- Fase 2 / Sprint 5 · 8 puntos · Depende de: E0-S5, E4-S2, E11-S1
- Rust, `crates/evals`
- Patrón: —
- Objetivo: medir cada palanca con el mismo set y la misma métrica.
- Alcance: set fijo en `evals/issues/`; matriz de perfiles (rol × arnés × proveedor × flags); ejecución en sandbox; recolección de tokens ponderados, éxito por verificadores, tiempo; reporte JSON y markdown en `docs/evals/`; comparación contra baseline; ejecución nocturna opcional.
- Criterios de aceptación:
  - Dado el mismo perfil y la misma semilla, cuando corre dos veces, entonces las métricas de tokens difieren < 10% (reproducibilidad razonable con modelos no deterministas).
  - Dado un reporte, cuando se genera, entonces incluye la diferencia porcentual contra `docs/evals/baseline.md` por rol.
- Fuera de alcance: evals de calidad subjetiva.

### E13-S2 · Experimentos A/B por rol
- Fase 2 / Sprint 6 · 5 puntos · Depende de: E13-S1, E10-S6, E3-S3
- Operación con `crates/evals`; resultados en `docs/evals/`
- Patrón: Feature flag
- Objetivo: decidir con datos qué queda activado por defecto.
- Alcance: experimentos RTK on/off, Graphify on/off, TTL 5m/1h/auto, router estático vs modelo fijo; un documento por experimento con hipótesis, resultado y decisión; la decisión se aplica en `roles/*.toml` por PR.
- Criterios de aceptación:
  - Dado los cuatro experimentos, cuando terminan, entonces cada uno tiene su documento con tokens ponderados por issue, tasa de éxito y la decisión tomada.
  - Dado una palanca sin mejora medible, cuando se decide, entonces queda apagada por defecto.
- Fuera de alcance: —

---

## Fase 3 · Cristalización, optimizador y UI

### E14 · Cristalización y Limceron

### E14-S1 · Detección de candidatos
- Fase 3 / Sprint 7 · 5 puntos · Depende de: E3-S5, E12-S5
- Rust, `crates/procedures`
- Patrón: Fingerprinting
- Objetivo: encontrar el trabajo que se repite igual.
- Alcance: fingerprint de tipo de tarea (kind del evento + rasgos del enriquecedor + rol); candidato cuando hay ≥ 3 trazas exitosas con el mismo fingerprint y baja varianza de pasos; `akctl procedures candidates`.
- Criterios de aceptación:
  - Dado 3 corridas exitosas de "reiniciar pod por OOM" con secuencias de tools similares, cuando se evalúa, entonces aparece como candidato con sus `run_id`.
  - Dado 3 corridas del mismo fingerprint con secuencias muy distintas, cuando se evalúa, entonces no es candidato y se registra el motivo.
- Fuera de alcance: clustering semántico.

### E14-S2 · Rol cristalizador
- Fase 3 / Sprint 7 · 8 puntos · Depende de: E14-S1, E4-S2
- Rust (rol y pipeline), `roles/crystallizer.toml`; salida en Limceron
- Patrón: JIT (perfilar → compilar), Structured Output
- Objetivo: convertir trazas en un procedimiento que compila, con tests y capacidades declaradas.
- Alcance: el rol lee las trazas del candidato y escribe `procedures/<name>/main.lceron.md` con capacidades, `budget`, `entropy_budget`, precondiciones, tests y rollback; el pipeline corre `limceron build` y `limceron audit` en el sandbox; abre una solicitud de promoción que entra por PR revisado por humano (invariante 7).
- Criterios de aceptación:
  - Dado un candidato, cuando el rol termina, entonces el `.lceron.md` compila, `limceron audit` devuelve su score y los tests pasan en sandbox.
  - Dado las capacidades declaradas, cuando se validan, entonces son un subconjunto de las capacidades del rol de origen.
  - Dado el `ask()` del procedimiento, cuando se inspecciona, entonces apunta al gateway (E14-S5), nunca a un proveedor directo.
- Fuera de alcance: procedimientos que cubren varios fingerprints.

### E14-S3 · Pipeline de promoción
- Fase 3 / Sprint 8 · 8 puntos · Depende de: E14-S2, E14-S4, E14-S6
- Rust, `crates/procedures`
- Patrón: State machine (candidate → shadow → canary → promoted → retired), Shadow deployment
- Objetivo: que ningún procedimiento actúe solo sin haber demostrado paridad con el agente.
- Alcance: shadow (corre en paralelo al agente sobre N eventos reales con capacidades en modo dry-run; se compara el resultado); canary (atiende X% de eventos reales con verificadores); promoción; desoptimización automática ante fallo de verificador o `entropy halt`; métrica `crystallization_rate`.
- Criterios de aceptación:
  - Dado un procedimiento en shadow, cuando corre, entonces no produce ningún efecto externo (test con capacidades dry-run y auditoría de llamadas).
  - Dado paridad ≥ umbral en N eventos, cuando se evalúa, entonces pasa a canary; si no, a `retired` con el informe.
  - Dado un canary cuyo verificador falla, cuando ocurre, entonces el evento vuelve al agente y el procedimiento regresa a `candidate` con el motivo.
- Fuera de alcance: promoción automática sin PR.

### E14-S4 · Runner de procedimientos Limceron
- Fase 3 / Sprint 7 · 5 puntos · Depende de: E3-S1, E6-S4
- Rust, `crates/procedures`, `crates/supervisor`
- Patrón: Supervisor, Object-capability
- Objetivo: ejecutar binarios Limceron con las credenciales que sus capacidades declaran y nada más.
- Alcance: lanzar el binario en el sandbox; el broker emite credenciales desde las capacidades declaradas; `budget` del binario ≤ asignación de la plataforma; captura de `metrics` y `health`; parseo del `Error("entropy budget exceeded")` como evento `procedure.deopt`.
- Criterios de aceptación:
  - Dado un procedimiento con capacidad `data.read` solamente, cuando intenta escribir, entonces falla por credenciales (no las tiene) y queda auditado.
  - Dado un `entropy halt`, cuando ocurre, entonces el evento `procedure.deopt` se emite en < 1 s y el evento original vuelve al agente.
  - Dado un presupuesto de plataforma menor que el `budget` compilado, cuando se lanza, entonces aplica el menor.
- Fuera de alcance: cross-compilación a WASM.

### E14-S5 · Gateway LLM
- Fase 3 / Sprint 7 · 8 puntos · Depende de: E5-S1, E11-S1
- Rust, `crates/gateway`
- Patrón: Proxy, Rate Limiter, Circuit Breaker
- Objetivo: una sola puerta a los modelos para procedimientos y plugins, con medición y sin llaves en sus manos.
- Alcance: endpoints OpenAI-compatible (`/v1/chat/completions`) y Anthropic-compatible (`/v1/messages`); auth por token de corrida emitido por el broker; enrutamiento a proveedores reutilizando los adaptadores de `drivers`; asientos en el ledger atribuidos al procedimiento; rate limit y breaker por llamador; presupuesto por procedimiento.
- Criterios de aceptación:
  - Dado un procedimiento Limceron con `ask()` apuntando al gateway, cuando corre, entonces la llamada se completa y el asiento del ledger lleva `procedure_id`.
  - Dado un token de corrida expirado, cuando llama, entonces 401.
  - Dado el binario del procedimiento, cuando se inspeccionan sus variables de entorno, entonces no contiene ninguna llave de proveedor.
- Fuera de alcance: cache de respuestas.

### E14-S6 · Replay determinista
- Fase 3 / Sprint 8 · 5 puntos · Depende de: E14-S4, E1-S1
- Rust, `crates/procedures`
- Patrón: Event replay
- Objetivo: probar un procedimiento contra el pasado antes de dejarlo tocar el presente.
- Alcance: ejecutar el procedimiento contra eventos históricos del event log con salidas de tools grabadas cuando existan; informe de paridad contra lo que hizo el agente; dry-run obligatorio.
- Criterios de aceptación:
  - Dado 100 eventos históricos de un fingerprint, cuando corre el replay, entonces produce un informe con coincidencias, diferencias y errores, sin efectos externos.
- Fuera de alcance: replay de corridas con interacción humana.

### E15 · Optimizador estadístico

### E15-S1 · Estadísticas por tipo de tarea y perfil
- Fase 3 / Sprint 9 · 5 puntos · Depende de: E5-S1, E14-S1
- Rust, `crates/ledger`
- Patrón: CQRS (vistas materializadas)
- Objetivo: la materia prima del optimizador.
- Alcance: por fingerprint y perfil: tasa de éxito, tokens ponderados (media y p95), tiempo, ratio de cache; refresco periódico; API de consulta.
- Criterios de aceptación:
  - Dado 30 días de ledger, cuando se consulta un fingerprint, entonces devuelve las estadísticas por perfil con el número de muestras.
- Fuera de alcance: —

### E15-S2 · Planificador de costo
- Fase 3 / Sprint 9 · 8 puntos · Depende de: E15-S1, E11-S2, E14-S3
- Rust, `crates/scheduler`
- Patrón: Strategy con estadísticas (optimizador tipo planificador de consultas), explore/exploit
- Objetivo: elegir el plan más barato que cumple calidad y SLA.
- Alcance: candidatos por tarea: procedimiento promovido, modelo pequeño + procedimiento, agente con perfil X; selección por costo esperado con umbral de éxito mínimo; epsilon pequeño de exploración; decisión y justificación registradas; simulación offline sobre el set de evals.
- Criterios de aceptación:
  - Dado un fingerprint con procedimiento promovido y éxito ≥ umbral, cuando llega un evento, entonces se elige el procedimiento y el agente no despierta.
  - Dado la simulación offline sobre el set de evals, cuando se compara con el router estático, entonces reduce los tokens ponderados por issue sin bajar la tasa de éxito.
  - Dado un plan con éxito estimado bajo el umbral, cuando se evalúa, entonces nunca se elige aunque sea el más barato.
- Fuera de alcance: aprendizaje online con bandits completos.

### E16 · Dashboard

### E16-S1 · UI de operación
- Fase 3 / Sprint 9–10 · 13 puntos · Depende de: E9-S1
- TypeScript estricto, `ui/` (React, cliente generado desde OpenAPI)
- Patrón: —
- Objetivo: ver issues, corridas, objetivos, costos, aprobaciones y procedimientos sin lógica de negocio en el navegador.
- Alcance: vistas de issues/runs/objectives, costos (tokens por issue, ratio de cache, tasa de cristalización), cola de aprobaciones con los mismos controles que las tarjetas, biblioteca de procedimientos con estado; sin escritura directa a la base.
- Criterios de aceptación:
  - Dado el cliente generado, cuando cambia el OpenAPI, entonces el build de la UI falla si hay incompatibilidad.
  - Dado una aprobación desde la UI, cuando se envía, entonces pasa por la misma API y la misma auditoría que Slack.
- Fuera de alcance: edición de políticas desde la UI.

---

## Fase 4 · SaaS

### E17 · Multi-tenant

### E17-S1 · Aislamiento por tenant
- Fase 4 · 13 puntos · Depende de: E9-S1, E3-S1
- Rust, `crates/store`, `crates/api`, `crates/supervisor`
- Patrón: Row-Level Security, Bulkhead por tenant
- Objetivo: que un tenant no vea ni afecte a otro.
- Alcance: RLS en todas las tablas; OIDC y RBAC; credenciales, presupuestos y sandboxes por tenant; perfil `subscription` prohibido para tenants externos (ya en E4-S1); evaluación de microVMs para el sandbox.
- Criterios de aceptación:
  - Dado un usuario del tenant A, cuando consulta recursos del tenant B por cualquier endpoint, entonces 404 (no existe para él) y queda auditado.
  - Dado un tenant con presupuesto agotado, cuando otro tenant trabaja, entonces no se ve afectado (test de aislamiento de cuotas).
- Fuera de alcance: facturación (E17-S2).

### E17-S2 · Metering y exportación
- Fase 4 · 5 puntos · Depende de: E17-S1, E5-S1
- Rust, `crates/ledger`
- Patrón: —
- Objetivo: exportar consumo por tenant y período para facturar.
- Criterios de aceptación:
  - Dado un período cerrado, cuando se exporta, entonces el total por tenant cuadra con la suma de asientos.
- Fuera de alcance: pasarela de pagos.

### E18 · Plugins WASM

### E18-S1 · Host de plugins con Wasmtime
- Fase 4 · 13 puntos · Depende de: E2-S1, E14-S5
- Rust, `crates/wasm-host` (wasmtime, component model)
- Patrón: Microkernel, Capability-based security
- Objetivo: que terceros extiendan normalizadores, enriquecedores y filtros sin poder romper el host.
- Alcance: contratos WIT para `normalizer`, `enricher`, `filter`; manifiesto de capacidades; límites de fuel y memoria; una instancia por tenant; sin red ni archivos salvo capacidad concedida; LLM solo vía capacidad `llm.complete` que pasa por el gateway; plugin de ejemplo en Rust y en JS.
- Criterios de aceptación:
  - Dado un plugin en bucle infinito, cuando se agota el fuel, entonces se termina y el host sigue sano.
  - Dado un plugin sin capacidad de red, cuando intenta abrir un socket, entonces falla.
  - Dado un plugin que llama a `llm.complete`, cuando se ejecuta, entonces el asiento del ledger lleva `plugin_id` y `tenant_id`.
- Fuera de alcance: marketplace.

### E19 · Arnés Agent SDK (opcional)

### E19-S1 · Arnés con el Agent SDK de Python
- Fase 4 · 8 puntos · Depende de: E4-S1, E10-S1
- Python 3.12, `python/agent-sdk-harness`. Motivo: solo si hacen falta tools o hooks en proceso que la CLI no permite.
- Patrón: Bridge (implementación), cliente generado desde OpenAPI
- Objetivo: paridad con el arnés CLI cuando el SDK aporte algo que la CLI no.
- Alcance: `setting_sources=[]` verificado en la versión fijada; tools del PEP como hooks del SDK; uso reportado a la API Rust; contenedor propio.
- Criterios de aceptación:
  - Dado la misma tarea, cuando corre en el arnés SDK y en el CLI, entonces los tokens del primer turno difieren < 5%.
  - Dado el bump de versión del SDK, cuando corre el test de prefijo, entonces falla si el prefijo creció por settings ajenos (L-001).
- Fuera de alcance: cualquier otro uso de Python.
