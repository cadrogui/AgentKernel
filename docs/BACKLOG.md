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

### E0-S1 · Workspace, CI y guardas de arquitectura (hecha 2026-10-06)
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

### E0-S2 · Postgres, migraciones y entorno de desarrollo (hecha 2026-10-06, ADR-0016)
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

### E0-S3 · Dominio y máquinas de estado (hecha 2026-10-06, ADR-0014)
- Fase 0 / Sprint 0 · 5 puntos · Depende de: E0-S1
- Rust, `crates/domain`
- Patrón: State (enums exhaustivos con transiciones como funciones), newtypes para IDs
- Objetivo: que las transiciones inválidas sean errores de tipo o errores explícitos, nunca estados corruptos.
- Alcance: tipos `Issue`, `Job`, `Run`, `Approval`, `Procedure`, `CanonicalEvent`, `Usage`, `RiskClass`; transiciones según `docs/ARCHITECTURE.md §6`; serialización serde estable.
- Criterios de aceptación:
  - Dado un `Issue` en `done`, cuando se intenta `lease()`, entonces devuelve `Err(InvalidTransition)` y el estado no cambia.
  - Dado cualquier secuencia aleatoria de transiciones válidas (proptest), cuando se aplica, entonces el estado final es alcanzable según el diagrama y ninguna transición sale de un estado terminal (terminales por entidad en `docs/ARCHITECTURE.md §6`; reformulado por el riesgo R8; **ratificado el 2026-12-17, H4** en `docs/status/revision-humana.md:355-360`).
  - Dado un `Approval` cuyo `artifact_hash` cambia, cuando se evalúa, entonces pasa a `superseded`.
- Fuera de alcance: persistencia (va en `store`).

### E0-S4 · Observabilidad base (hecha 2026-10-06, ADR-0017)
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

### E0-S6 · Imagen base del sandbox (hecha 2026-10-05 salvo kubectl y la doc de terraform, diferidos)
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

### E1-S1 · Event log append-only con idempotencia (hecha 2026-10-06)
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

### E1-S2 · Ingress de GitHub (hecha 2026-10-06, ADR-0023)
- Fase 1 / Sprint 1 · 5 puntos · Depende de: E1-S1
- Rust, `crates/ingress`
- Patrón: Message Translator, Pipes & Filters
- Objetivo: convertir webhooks de GitHub en eventos canónicos verificados.
- Alcance: verificación HMAC-SHA256 (`X-Hub-Signature-256`), `X-GitHub-Delivery` como `dedupe_key`, normalización de `push`, `pull_request`, `check_suite`, `check_run`, `issue_comment`, `pull_request_review`, `deployment_status`; fixtures grabadas en `crates/ingress/fixtures/github/`.
- Criterios de aceptación:
  - Dado un payload con firma inválida, cuando llega, entonces responde 401 y no se escribe ningún evento.
  - Dado cada fixture, cuando se normaliza, entonces produce el `CanonicalEvent` esperado (snapshot test) con `subject.repo` y `subject.pr` correctos.
  - Dado un `check_suite.completed` con conclusión `failure`, cuando se normaliza, entonces el payload incluye solo los checks fallidos y sus URLs, nunca el log completo.
  - Dado un webhook causado por el propio actor de la plataforma (comentario, push o review hechos con la identidad del agente), cuando se normaliza, entonces el evento queda marcado como propio (`subject.self_actor = true`, escrito solo después de verificar la identidad del emisor) para que no se asocie al issue ni dispare `PendingEvents` (eco del agente, ADR-0003 y ADR-0020; **ratificado el 2026-12-17, H4** en `docs/status/revision-humana.md:355-360`).
  - Dado un webhook de un tercero, con firma válida y `"actor": "self"` (o `self_actor`) en el cuerpo, cuando se normaliza, entonces `subject.self_actor` queda ausente o en `false`: la marca sale solo de la identidad verificada del emisor (`sender.login` o app id configurados), nunca de un campo del payload (ADR-0023; **ratificado el 2026-12-17, H4** en `docs/status/revision-humana.md:355-360`).
- Fuera de alcance: GitLab (E12-S1).

### E1-S3 · Ingress de Alertmanager y Grafana (hecha 2026-10-06, ADR-0023)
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

### E1-S4 · Hooks genéricos firmados (hecha 2026-10-06, ADR-0023)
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

### E1-S5 · Outbox transaccional y bus interno (hecha 2026-10-06, ADR-0020)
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

### E2-S1 · Router por contenido (hecha 2026-10-06, ADR-0020)
- Fase 1 / Sprint 1 · 5 puntos · Depende de: E1-S5, E0-S3
- Rust, `crates/rules`
- Patrón: Content-Based Router
- Objetivo: decidir en código, sin LLM, qué hacer con cada evento.
- Alcance: reglas declarativas en `policies/routing.toml` compiladas a tipos en el arranque (falla si una regla es inválida); acciones `create_issue`, `update_issue`, `annotate`, `ignore`, `direct_action`; cada regla declara rol, prioridad y clase de riesgo esperada.
- Criterios de aceptación:
  - Dado `check_suite.completed` fallido sobre un PR abierto por un agente, cuando se enruta, entonces produce `update_issue` sobre el issue del PR con el resumen de checks fallidos.
  - Dado un evento sin regla, cuando se enruta, entonces se registra `rules.unmatched` y no se crea trabajo.
  - Dado el set de fixtures de ingress, cuando corre el test de cobertura de reglas, entonces cada `kind` conocido tiene al menos una regla o una exclusión explícita.
  - Dado un evento marcado como propio del actor de la plataforma (E1-S2: `subject.self_actor = true`) con `source` que puede verificar al emisor (`github`, `internal`), cuando se enruta, entonces no se asocia al issue (`attach_event`) ni crea trabajo: se registra como anotación y no dispara `PendingEvents` (**ratificado el 2026-12-17, H4** en `docs/status/revision-humana.md:355-360`).
  - Dado un evento de una fuente que no verifica al emisor (`alertmanager`, `grafana`, `hook`) con `subject.self_actor = true`, o cualquier evento con `payload.actor = "self"`, cuando se enruta, entonces la marca no tiene efecto (una alerta crea su issue igual; **ratificado el 2026-12-17, H4** en `docs/status/revision-humana.md:355-360`).
  - Dado N eventos con la misma huella nueva enrutados en paralelo, cuando terminan, entonces hay un solo issue activo con esa huella.
- Fuera de alcance: recarga en caliente de reglas.

### E2-S2 · Coalescing por ventanas (hecha 2026-10-06, ADR-0020)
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

### E2-S3 · Cola de trabajo con leases (hecha 2026-10-06)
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

### E2-S4 · Prioridad y bulkheads (hecha 2026-10-10, ADR-0031)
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

### E2-S5 · Cero wakes sin trabajo (hecha 2026-10-06)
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

### E2-S6 · Agrupación por TTL de rol (hecha 2026-10-15, ADR-0041)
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
- Hecho (2026-10-15, ADR-0041): la agrupación es opt-in por rol (`AK_ROLE_TTL_POLICY`); urgente = severidad alta/crítica o mención humana.

### E3 · Supervisor y sandbox

### E3-S1 · Runner de sandbox con Docker (hecha 2026-10-06, ADR-0019)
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

### E3-S2 · Inyección de credenciales efímeras (hecha 2026-10-17 salvo la renovación, ADR-0048)
- Fase 1 / Sprint 3 · 3 puntos · Depende de: E3-S1, E6-S4
- Rust, `crates/supervisor`
- Patrón: —
- Objetivo: que las credenciales vivan solo en el sandbox y solo mientras dura la corrida.
- Alcance: inyección como archivos con permisos 0600 o variables de entorno al arranque; filtro de redacción sobre stdout/stderr/trazas con los valores inyectados; expiración ≤ duración máxima de la corrida.
- Criterios de aceptación:
  - Dado una corrida con credenciales, cuando se busca cualquier valor inyectado en la traza almacenada, entonces no aparece.
  - Dado una credencial con expiración de 30 minutos y una corrida de 45, cuando pasa el minuto 30, entonces la herramienta falla por auth y la corrida solicita renovación al broker en vez de abortar. **Diferido y criterio reformulado ratificado (H18, 2026-12-17, `docs/status/revision-humana.md:435-440`; ADR-0048):** no hay canal del sandbox al worker y una variable no cambia en un proceso vivo; la herramienta falla por auth y la corrida sigue, la renovación en caliente queda como historia aparte (`E3-S2b`), y el worker rechaza al arrancar cualquier rol cuya credencial tenga `ttl_secs < run_timeout_secs` (RH-06 / T-15, 2026-12-21).
- Implementación: el rol declara `credentials`; el worker las pide al broker y las inyecta como variables del proceso (no archivos: ADR-0048 explica por qué); una denegada bloquea el issue con `credential_denied`; revocación al terminar. Además resolvió D12 (revocar al cambiar el catálogo, tope por corrida, lista negra de `env_var`, `sync --allow-empty`) y H17 (`AK_ENV` obligatoria).
- Fuera de alcance: rotación automática.

### E3-S3 · RTK en el sandbox (hecha 2026-10-10 sin Terraform, ADR-0029)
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

### E3-S6 · Guardas del sandbox: lecturas grandes y aislamiento de red (hecha 2026-10-15, ADR-0046)
- Fase 1 / Sprint 2b · 3 puntos · Depende de: E3-S1, E3-S3, E6-S2 · ADR-0034
- Rust, `crates/supervisor`, ejecutable de hooks del sandbox (el mismo del PEP)
- Patrón: Guard (PreToolUse)
- Objetivo: que el agente no se trague archivos enteros por `Read` y que el sandbox no llegue a la base.
- Alcance: hook PreToolUse sobre `Read` en los settings explícitos; si el archivo supera `max_read_lines` del rol (400 por defecto) y la llamada no trae `offset`/`limit`, bloquea con un mensaje accionable (tamaño, leer por tramos, `rg -n`); binario estático que lee stdin con timeout y no depende de `PATH` ni de `HOME` (L-210); métrica `read_guard_blocks_total{role}`; al arrancar en `docker`, el worker verifica que la red del sandbox no tenga conectado ningún contenedor salvo el proxy y los `ak-run-*` propios.
- Criterios de aceptación:
  - Dado un `Read` sin `offset` de un archivo de 2.000 líneas, cuando corre el hook, entonces la tool no se ejecuta, el agente recibe el tamaño y la sugerencia, y la métrica sube.
  - Dado un `Read` con `offset` y `limit`, o de un archivo de 100 líneas, cuando corre el hook, entonces pasa en menos de 50 ms.
  - Dado el hook con `PATH` vacío y un `HOME` inexistente, cuando recibe el payload, entonces decide igual y no cuelga si stdin no se cierra.
  - Dado un contenedor ajeno conectado a la red del sandbox, cuando arranca el worker en `docker`, entonces no arranca y el error nombra el contenedor.
- Fuera de alcance: delegar la lectura a otro modelo (E11-S5).

### E3-S4 · Herramientas largas en background (hecha 2026-10-19, ADR-0057)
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

### E3-S5 · Captura de trazas (hecha 2026-10-10, ADR-0028)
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

### E3-S7 · Seccomp del sandbox (hecha 2026-10-10)
- Fase 1 / Sprint 3 · 3 puntos · Depende de: E3-S1, E3-S3
- Docker, `infra/sandbox/`
- Patrón: Defense in depth
- Objetivo: que un proceso del agente no pueda robar el descriptor del stream de la CLI.
- Alcance: perfil seccomp propio para los contenedores de corrida que niegue `ptrace`, `process_vm_readv/writev` y `pidfd_getfd` (residual de D3 en ADR-0029; Docker Desktop no trae Yama).
- Criterios de aceptación:
  - Dado un proceso del agente que intenta `ptrace` o `pidfd_getfd` sobre la CLI, cuando se ejecuta en el sandbox, entonces la llamada falla con EPERM y el stream no recibe nada inyectado.
  - Dado el perfil, cuando corre `just test-sandbox`, entonces la CLI y RTK siguen funcionando.
- Fuera de alcance: AppArmor/SELinux.

### E4-S1 · Puerto de ejecución, Bridge y fábrica de perfiles (hecha 2026-10-06)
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

### E4-S2 · Arnés Claude Code CLI (hecha 2026-10-06)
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

### E4-S3 · Decoradores del puerto de ejecución (hecha 2026-10-10, ADR-0030)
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

### E4-S4 · Política resume vs handoff (hecha 2026-10-17, ADR-0051)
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
- Implementación (ADR-0051): handoff por extracción determinista del transcript en toda corrida (la variante con el modelo queda diferida: otra llamada por corrida); además del TTL, la decisión mira perfil, `l0_hash`, el resultado de la corrida anterior, el motivo del wake y el contexto acumulado; reanudar reusa `cwd` y `.home` de la sesión, solo en modo host. `--resume` con la CLI real queda por verificar en la primera corrida real.

### E4-S5 · Adaptador de proveedor "suscripción" (uso interno) (hecha 2026-10-06)
- Fase 1 / Sprint 2 · 2 puntos · Depende de: E4-S1
- Rust, `crates/drivers`
- Patrón: Adapter
- Objetivo: usar la suscripción del usuario con la CLI sin romper las reglas de Anthropic ni quedarse a oscuras cuando se agota.
- Alcance: verificación del estado de login al arrancar el worker; clasificación del error de límite agotado; al agotarse, pausar el rol y notificar; prohibido fuera del tenant interno (E4-S1).
- Criterios de aceptación:
  - Dado un worker sin login, cuando arranca con un perfil `subscription`, entonces falla el health check con motivo claro.
  - Dado un error de límite de uso, cuando ocurre, entonces el rol pasa a `paused` con motivo `subscription_quota` y se emite notificación.
- Fuera de alcance: cualquier uso para terceros.

### E4-S6 · Cuota de suscripción proactiva y reanudación automática (hecha 2026-10-15, ADR-0033)
- Fase 1 / Sprint 2b · 5 puntos · Depende de: E4-S5, E2-S3 · ADR-0033, ADR-0034, ADR-0035
- Rust, `crates/drivers`, `crates/domain`, `crates/store`, `crates/scheduler`
- Patrón: Policy (gate puro), Token Bucket observado
- Objetivo: no agotar la ventana de 5 h (ni la semanal) por sorpresa y, si se agota, volver a trabajar sin intervención humana.
- Alcance: parsear todas las `rate_limit_event` (con `utilization`); tabla `provider_quota` con la última observación por ventana y la EWMA de costo por corrida del rol; `QuotaGate` puro en `ak-domain` con umbrales de aviso y reserva y una ventana de diferimiento (5 h y semanal; gana la más restrictiva; valores por defecto en código y sobrescribibles en `policies/quota.toml`); `role_holds` persistidos, que la consulta de accionables excluye; reanudación por vencimiento del hold (`resets_at` + margen + jitter, o backoff de 15/30/60 min con tope de 2 h si no hay `resets_at`); las corridas rechazadas por cuota no cuentan intentos ni para el tope diario; eventos `quota.warning`, `role.paused` (con `until`) y `role.resumed`; se elimina la pausa en memoria del worker.
- Criterios de aceptación:
  - Dada una observación de la ventana de 5 h al 85% y un issue no urgente, cuando el scheduler decide, entonces el job queda en cola sin arrendarse (el checkout lo frena) hasta `resets_at` y se emite un solo `quota.warning` para esa ventana.
  - Dado el mismo 85% y un incidente `critical`, cuando el scheduler decide, entonces el job se arrienda.
  - Dada una corrida rechazada con `UsageLimit` y `resets_at` = T, cuando pasa T + margen, entonces el issue vuelve a correr sin intervención, sin intento consumido, y la primera observación `allowed` emite `role.resumed`.
  - Dado un worker reiniciado durante un hold, cuando arranca, entonces el rol sigue en hold hasta `until` (no hay estado en memoria).
  - Dado un `UsageLimit` sin `resets_at`, cuando se repite el rechazo, entonces los holds siguen el backoff 15/30/60 min con tope de 2 h.
  - Dada la ventana semanal al 92% con la de 5 h al 10%, cuando llega trabajo no urgente, entonces espera (gana la ventana más restrictiva).
  - Dado un rol en hold, cuando corre el scheduler, entonces `wakes_idle_total` no aumenta.
  - Dado un hold que vence con 12 issues encolados del mismo perfil, cuando el scheduler decide, entonces arrienda un solo job (la sonda) hasta que exista una `rate_limit_event` posterior al vencimiento (ADR-0034 §3).
  - Dado un perfil sin ninguna observación (`unknown`) o con la última más vieja que la ventana (`unavailable`), cuando llega trabajo, entonces pasa como `healthy`; solo `rejected`/`UsageLimit` cuentan como `exhausted`, y la estimación de costo se expone marcada `estimated` (ADR-0035 §1).
  - Dado un worker caído durante 3 períodos de una tarea periódica, cuando vuelve, entonces la tarea corre una vez y la siguiente se calcula desde ahora (sin repetir las perdidas).
- Fuera de alcance: el endpoint no documentado `api/oauth/usage` (decisión del usuario, 2026-10-08) y la rotación entre varias cuentas.

### E4-S7 · Failover a la API para trabajo crítico (apagado por defecto) (hecha 2026-10-19, apagado por defecto, ADR-0059)
- Fase 1 / Sprint 3a · 3 puntos · Depende de: E4-S6, E5-S2, E4-S1 · ADR-0035
- Rust, `crates/domain`, `crates/scheduler`, `crates/drivers`
- Patrón: Strategy (perfil por corrida), Guard
- Objetivo: que un incidente crítico no espere al reinicio de la ventana de la suscripción, sin abrir una fuga de gasto.
- Alcance: `[failover] critical_to_api` y `max_runs_per_hold` en `policies/quota.toml` (sin el archivo, apagado); solo trabajo `critical` con la ventana `exhausted` y un hold vigente; perfil API del rol (si no hay, no hay failover); cambio de proveedor solo entre corridas; el presupuesto de E5-S2 manda (sin remanente para la EWMA de costo del perfil API, no hay failover); evento `quota.failover` en tiempo real; `runs.profile = api` con el motivo.
- Criterios de aceptación:
  - Dada la configuración por defecto, un hold por cuota y un incidente `critical`, cuando el scheduler decide, entonces el incidente espera el hold (no hay failover).
  - Dado `critical_to_api = true`, un hold vigente y un incidente `critical` con presupuesto disponible, cuando el scheduler decide, entonces la corrida usa el perfil API, se emite `quota.failover` y el ledger asienta el costo real.
  - Dado el mismo caso con un issue no crítico, cuando decide, entonces espera el hold.
  - Dado un rol sin presupuesto suficiente para la estimación, cuando llega el incidente, entonces no hay failover y el aviso lo dice.
  - Dados 3 incidentes críticos durante el mismo hold con `max_runs_per_hold = 2`, cuando se deciden, entonces solo 2 corren por la API.
  - Dado un rol sin perfil API, cuando aplica la condición, entonces no hay failover y queda registrado el motivo.
- Fuera de alcance: cascadas a otros proveedores (barato, gratis), suscripciones compartidas o imitación de clientes oficiales (descartado en ADR-0035).

### E5 · Ledger y presupuestos

### E5-S1 · Uso canónico, precios versionados y tokens ponderados (hecha 2026-10-06)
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

### E5-S2 · Presupuestos jerárquicos (hecha 2026-10-10, ADR-0022)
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

### E5-S3 · Circuit breaker (hecha 2026-10-10, ADR-0022)
- Fase 1 / Sprint 3 · 5 puntos · Depende de: E5-S1, E2-S5
- Rust, `crates/ledger`, `crates/scheduler`
- Patrón: Circuit Breaker
- Objetivo: cortar el gasto cuando un agente da vueltas sin avanzar.
- Alcance: disparadores por issue y por rol: N corridas sin cambio de estado, N fallos consecutivos **del agente** (clases de ADR-0035 §2: cuota, rate limit, login, spawn, lease vencido, cancelación y timeout sin actividad no cuentan), `weighted_tokens` de una corrida > 3 × p95 móvil del rol; estado `paused` con motivo; reset manual por `akctl` o Slack con auditoría; umbrales en `roles/*.toml`.
- Criterios de aceptación:
  - Dado 3 corridas seguidas de un issue sin cambio de estado (N=3), cuando termina la tercera, entonces el issue pasa a `paused` con motivo `no_progress` y se notifica.
  - Dado una corrida con tokens 4× el p95 del rol, cuando se registra, entonces el rol pasa a `paused` con motivo `token_spike`.
  - Dado un reset manual, cuando se ejecuta, entonces queda un evento `breaker.reset` con el actor y el issue vuelve a `queued`.
  - Dadas 6 corridas seguidas rechazadas por `UsageLimit` (con `role_consecutive_failures = 5`), cuando termina la sexta, entonces el breaker no se dispara y el rol solo tiene el hold de cuota, que vence solo (ADR-0035 §2).
  - Dado un `NotLoggedIn`, cuando ocurre, entonces el perfil queda en hold con motivo `auth` y sale un aviso en tiempo real; el breaker no cuenta la corrida.
  - Dado un `Timeout` con actividad en el stream hasta el final, cuando se evalúa, entonces cuenta como falla del agente; uno sin actividad, no.
- Fuera de alcance: breaker adaptativo.

### E5-S4 · Métricas de eficiencia y digest (hecha 2026-10-17, ADR-0056)
- Fase 1 / Sprint 3 · 3 puntos · Depende de: E5-S1, E7-S3 · ADR-0056
- Rust, `crates/ledger`, `crates/api`
- Patrón: CQRS (vista parametrizada `role_efficiency`; sin materializar hasta E16, ADR-0056)
- Objetivo: ver cada día si el ahorro es real.
- Alcance: vistas `weighted_tokens_per_delivered_issue{role}`, `cache_hit_ratio{role}`, `wakes_idle_total`, `rtk_bytes_saved_total`, `runs_without_progress{role}`; `akctl stats`; digest diario a Slack con esas cifras (plantilla, sin LLM).
- Criterios de aceptación:
  - Dado un día con 10 issues entregados y 4M de tokens ponderados, cuando se consulta `akctl stats --period day`, entonces muestra 400k por issue.
  - Dado el digest diario, cuando se envía, entonces el ledger no registra ningún asiento atribuido al canal.
- Fuera de alcance: dashboard (E16).

### E5-S5 · Chequeo de retiro de modelos (hecha 2026-10-15, ADR-0036)
- Fase 1 / Sprint 3a · 2 puntos · Depende de: E5-S1, E1-S5 · ADR-0036
- Rust, `crates/ledger`, `ak-server` (tarea periódica)
- Patrón: Scheduled check, Observer
- Objetivo: enterarse con anticipación de que un modelo usado se retira, sin depender de que alguien lo lea en un anuncio.
- Alcance: tarea semanal sin LLM; compara los modelos de `policies/prices.toml` y de los perfiles en `AK_ROLES_DIR` contra la fuente oficial de deprecaciones (URL y formato fijados en `infra/versions.toml`); `model.retirement_scheduled` (en tiempo real con 30 días o menos, en el digest si falta más) y un issue de mantenimiento para el humano; `model.retirement_check_failed` una vez por episodio si la fuente falla; nunca cambia modelos ni precios.
- Criterios de aceptación:
  - Dado un modelo de un rol con retiro en 20 días según la fuente (falsa, local), cuando corre la tarea, entonces se emite un `model.retirement_scheduled` en tiempo real con el modelo, la fecha y los roles que lo usan, y no se repite en la corrida siguiente.
  - Dada la fuente caída o con formato desconocido, cuando corre la tarea, entonces se emite `model.retirement_check_failed` y no un "sin novedades".
  - Dado un retiro detectado, cuando se revisa el repo, entonces `policies/` y `roles/` no cambiaron.
- Fuera de alcance: migrar de modelo automáticamente.

### E6 · Políticas, aprobaciones y broker

### E6-S1 · Clasificador de riesgo (hecha 2026-10-10)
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

### E6-S2 · Motor de políticas con Cedar (hecha 2026-10-10, ADR-0038)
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

### E6-S3 · Saga de aprobación (hecha 2026-10-16, ADR-0047)
- Fase 1 / Sprint 3 · 8 puntos · Depende de: E6-S2, E7-S2, E0-S3
- Rust, `crates/policy`, `crates/scheduler`
- Patrón: Process Manager / Saga con estado persistido
- Objetivo: que una acción R3 espere a un humano sin gastar tokens y sin poder saltarse el control.
- Alcance: `approval_request` emitido por el PEP con `artifact_hash` (hash del plan, del diff o del comando normalizado); la corrida termina con handoff; tarjeta al canal; decisión humana autenticada; timeout configurable → `expired`, que equivale a un rechazo (nunca aprobación tácita); `superseded` si cambia el hash; al aprobar, el broker emite credencial atada a `approval_id` y el scheduler programa el wake en frío.
- Criterios de aceptación:
  - Dado un `approval_request`, cuando se crea, entonces la corrida ya terminó y `runs.state == finished` con `handoff` escrito.
  - Dado una aprobación vigente y un plan cuyo hash cambió, cuando el agente intenta aplicar, entonces el PEP bloquea y la aprobación pasa a `superseded`.
  - Dado una solicitud sin respuesta tras el timeout, cuando vence, entonces pasa a `expired` (equivale a rechazo; ver `docs/ARCHITECTURE.md §6`) y el issue a `blocked` (**ratificado el 2026-12-17, H4** en `docs/status/revision-humana.md:355-360`).
  - Dado un intento de aprobación desde una identidad no autorizada o desde un agente, cuando llega, entonces se rechaza y queda auditado.
  - Dado el usuario de base de datos de la app, cuando intenta crear o revocar una API key (en particular con scope `approve`), entonces Postgres lo rechaza: las keys se gestionan solo desde un rol administrativo propio (QA de E9-S1, ADR-0021; **ratificado el 2026-12-17, H4** en `docs/status/revision-humana.md:355-360`).
  - Dado el usuario de base de datos de la app, cuando registra una aprobación o un rechazo con el `key_id` (o el prefijo, el owner o el `secret_sha256`) de la key de un humano pero sin el secreto de esa key, entonces Postgres lo rechaza (42501): la función de decisión recibe el secreto del request, lo verifica en la base con comparación de tiempo constante y toma al humano del `owner` de la key, nunca de un parámetro (misma garantía que `reopen_issue_with_key`, QA de E9-S2, ADR-0024; **ratificado el 2026-12-17, H4** en `docs/status/revision-humana.md:355-360`).
- Fuera de alcance: aprobaciones multi-firma.
- Hecho (2026-10-16, ADR-0047): tabla `approvals` con guarda también para el dueño; `request_approval` exige corrida terminada `awaiting_approval` con handoff; `decide_approval_with_key` prueba el secreto de la key (tiempo constante) y toma al humano del `owner`, y sin scope `approve` deja `approval.decision_denied`; `expire_approvals` con el reloj de la base; salir de `waiting_approval` solo por la saga (`issues_approval_guard`); `credential_approval_is_valid` conectada (aprobada, mismo issue, corrida posterior, `use_by` de 1 h); el worker revalida en el host el pedido del PEP y escribe las aprobaciones vigentes en `/ak/pep.json` (el PEP pasa el `approval_id` solo con el hash aprobado); `approval.*` reservado.

### E6-S4 · Broker de credenciales (hecha 2026-10-16, ADR-0043)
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

### E6-S5 · PEP en el sandbox (hecha 2026-10-16, ADR-0045)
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

### E7-S1 · Adaptador Slack con Socket Mode (hecha 2026-10-06, ADR-0027)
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

### E7-S2 · Tarjetas de aprobación R3 (hecha 2026-10-16, ADR-0047)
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
- Hecho (2026-10-16, ADR-0047): tarjeta determinista desde `approval.requested` (`cards::request_card`) con Aprobar, Rechazar y Pedir cambios (rechazo con `changes_requested`); confirmación tipeada por modal (`views.open`) verificada por la base; el adaptador decide con la key `approve` personal de cada aprobador (`key_env` en `approvers.toml`), nunca con la suya; quien no puede decidir recibe un efímero y su intento queda auditado en la base; la tarjeta pasa a su estado final con `chat.update`.

### E7-S3 · Notificaciones y digest (hecha 2026-10-06, ADR-0027)
- Fase 1 / Sprint 3 · 3 puntos · Depende de: E7-S1
- Rust, `crates/channels-slack`
- Patrón: Template, Aggregator
- Objetivo: tiempo real solo para lo que lo merece.
- Alcance: tiempo real para incidentes, aprobaciones y breakers; digest configurable (hora/día) para el resto; plantillas desde datos estructurados; sin LLM.
- Criterios de aceptación:
  - Dado 40 eventos de baja prioridad en una hora, cuando cierra la ventana, entonces se envía un solo mensaje de digest.
  - Dado un `breaker.tripped`, cuando ocurre, entonces el mensaje sale en menos de 5 segundos.
- Fuera de alcance: preferencias por usuario.

### E7-S4 · Comandos y texto libre (hecha 2026-10-19, ADR-0060)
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
- Insumo de diseño (2026-10-08, sin decidir; idea de Cairn): una "pista" humana asincrónica, es decir texto libre en un hilo asociado que se guarda como dato con procedencia `human` y entra a L2 en el próximo wake del issue **sin despertar al agente por sí sola** (salvo mención directa). Es una alternativa más liviana que `needs_human` (H12): el humano agrega contexto cuando quiere, sin bloquear el issue.
- Estado (2026-10-19): implementada en la rama `e7s4` (ADR-0060). Migraciones `20261019080000_manual_pause_reasons` y `20261019080100_manual_pause_functions`: pausa manual de rol y de issue, solo para `agentkernel_operator`. Endpoints de control, `GET /v1/budgets`, búsqueda inversa de hilos y `POST /v1/issues/{id}/comments`. El router tiene destino por id (`issue = ...`). `/ak` con permisos por persona (`commands` en `approvers.toml`) y key personal para pausar, reanudar y resetear. Texto libre → `comment.human`: sin mención respeta la ventana `human_comment`; con mención es urgente y despierta como mención humana. `akctl pause|resume` por la API. Insumo de Cairn: el comentario entra a L2 como dato cercado (resumen del evento). Sin mención despierta igual, después de la ventana del rol.

### E7-S5 · Estado visible del agente y notificador común (hecha 2026-10-16, ADR-0044)
- Fase 1 / Sprint 3c · 8 puntos · Depende de: E7-S3, E2-S3, E5-S3 · ADR-0033, ADR-0034
- Rust, `crates/notify` (nuevo), `crates/store`, `crates/ak-worker`, `crates/api`, `crates/channels-slack`
- Patrón: Observer, Template, Aggregator
- Objetivo: que el humano sepa en todo momento si cada agente está trabajando, esperando (y por qué) o terminado, por el canal que elija.
- Alcance: estado visible derivado de las máquinas de issue, job y run (`queued`, `working`, `waiting{approval|quota|budget|breaker|human|no_worker}`, `done`, `failed`); fatiga de avisos por `(tenant, rol, clase de falla)` persistida; latido del worker y `worker.missing`/`worker.back`; salida `needs_human` detrás de `[agent] allow_needs_human` (ADR-0034); evento `agent.state_changed` emitido en la misma transacción que la transición; `runs.last_activity_at` y `runs.current_tool` (solo el nombre) actualizados desde el stream cada 30 s como máximo; `run.stalled` tras `AK_RUN_STALL_SECS` sin actividad; `GET /v1/runs` los expone; ruteo, digest, plantillas y saneado se extraen de `channels-slack` a `ak-notify` con el trait `Channel { send, edit }`; los checkpoints editan el mensaje de estado.
- Criterios de aceptación:
  - Dada una corrida que pasa de `running` a `waiting_approval`, cuando ocurre, entonces existe un solo `agent.state_changed` con `to = waiting` y `reason = approval`, y Slack lo recibe en tiempo real.
  - Dada una transición revertida (rollback de la transacción), cuando se consulta el log, entonces no hay `agent.state_changed`.
  - Dada una corrida sin actividad en el stream durante `AK_RUN_STALL_SECS`, cuando vence el plazo, entonces se emite un solo `run.stalled`.
  - Dados 30 cambios a `working` en una hora, cuando cierra la ventana, entonces van en un solo digest; los `done` y `failed` salen en el momento.
  - Dado el `current_tool` de una corrida, cuando se audita, entonces nunca contiene la entrada de la herramienta.
  - Dadas 6 corridas del mismo rol que fallan con la misma clase, cuando se notifican, entonces sale un solo aviso en tiempo real y las otras 5 van al digest como contador; tras un éxito del rol, la siguiente falla vuelve a avisar en tiempo real. El estado sobrevive a un reinicio del adaptador (`notification_fatigue`).
  - Dado trabajo encolado y ningún latido en `worker_heartbeats` durante `AK_WORKER_STALE_SECS`, cuando corre el loop del server, entonces se emite un solo `worker.missing`, lo encolado se ve como `waiting{no_worker}`, y al volver un latido se emite `worker.back`.
  - Dado un rol con `allow_needs_human` y una corrida que termina con `AK-NEEDS-HUMAN: <pregunta>`, cuando se procesa, entonces el issue queda `blocked` con motivo `needs_human` y la pregunta, sale un aviso en tiempo real, y al reabrir con `--comment` la respuesta llega a L2 entre cercas; sin la opción, el marcador se ignora y se cuenta.
  - Dado un issue con dos `needs_human` sin cambio de estado entre ellos, cuando llega el segundo, entonces queda `blocked` y no se reabre solo; ninguna respuesta humana crea ni resuelve un `approval_request`.
- Fuera de alcance: hooks de Claude Code como fuente de estado (son señal, no autoridad; ADR-0033) y preferencias por usuario.

### E7-S6 · Avisos por Telegram (hecha 2026-10-19, ADR-0061)
- Fase 1 / Sprint 3c · 3 puntos · Depende de: E7-S5 · ADR-0033
- Rust, `crates/channels-telegram` (binario `ak-telegram`)
- Patrón: Adapter
- Objetivo: recibir los mismos avisos que Slack en el teléfono, sin abrir ninguna superficie de control.
- Alcance: cliente de la API v1 con una key `read`; Bot API con `sendMessage` y `editMessageText`, sin `parse_mode` y sin previsualización de enlaces; destinos solo de `AK_TELEGRAM_CHAT_IDS`; sin `getUpdates` (los mensajes entrantes se ignoran); token como `Secret`; cursor en archivo; backoff ante 429 respetando `retry_after`; tests contra un Telegram falso local.
- Criterios de aceptación:
  - Dado un `agent.state_changed` a `waiting`, cuando llega, entonces sale un mensaje de texto plano a cada chat de la allowlist en menos de 5 segundos.
  - Dado un dato del evento con `*negrita*`, `<a href>` o una URL, cuando se envía, entonces llega como texto inerte (sin `parse_mode`, sin preview).
  - Dado un 429 con `retry_after: 3`, cuando ocurre, entonces el reintento espera al menos 3 segundos y el aviso no se pierde.
  - Dado el adaptador, cuando se revisa el grafo de dependencias, entonces `lint-arch` pasa y la key no tiene `operate` ni `approve`.
- Fuera de alcance: comandos y aprobaciones por Telegram (necesitan otro ADR).
- Estado (2026-10-19): implementada en la rama `e7s6` (ADR-0061, sin migración). Cliente de la API sin métodos de escritura; un aviso sale a todos los chats y su `Sent` lleva cada `chat:mensaje` para editarlo; un 429 espera el `retry_after` (hasta 5 veces, ≤ 300 s), y un reintento tras una falla parcial no repite el aviso a los chats que ya lo tenían. Lo de baja prioridad va al digest (Telegram no tiene hilos).

### E7-S7 · Checkpoints y estado final declarado (hecha 2026-10-17, ADR-0053)
- Fase 1 / Sprint 3c · 5 puntos · Depende de: E7-S5, E10-S1 · ADR-0033, ADR-0036
- Rust, `crates/context`, `crates/drivers`, `crates/store`
- Patrón: Memento (snapshot de progreso)
- Objetivo: que el humano vea en una línea qué está haciendo el agente sin leer el stream, y que la próxima corrida tenga ese rastro.
- Alcance: regla del formato `AK-CHECKPOINT: <qué pasó, dónde, siguiente paso>` en la sección `rules` de L0 (con el golden regenerado); extracción en el driver con un tope de 200 caracteres, uno cada 60 s y 20 por corrida (el resto se descarta y se cuenta); redacción del entorno; tabla `run_checkpoints`; evento `run.checkpoint`; los canales editan el mensaje de estado; el último checkpoint entra en el handoff de E4-S4 como dato de terceros (L2, con cerca).
- Criterios de aceptación:
  - Dada una corrida que emite 3 checkpoints separados por más de 60 s, cuando termina, entonces hay 3 filas, 3 eventos y el mensaje de Slack quedó editado con el último.
  - Dados 2 checkpoints en 10 segundos, cuando se procesan, entonces se conserva uno y el descarte queda contado.
  - Dado un checkpoint que contiene un valor del entorno del sandbox, cuando se guarda, entonces está redactado.
  - Dado el L0 del rol, cuando se compara con el golden, entonces la regla está y el hash es idéntico para todos los agentes del rol.
  - Dada una corrida que termina con `AK-STATUS: blocked — <motivo>`, cuando se procesa, entonces no se corre el verificador, la corrida queda `agent_blocked`, cuenta intento y breaker, y sale un aviso.
  - Dada `AK-STATUS: done_with_concerns — <motivo>` y un verificador que aprueba, cuando termina, entonces el issue pasa a `done` y además sale `run.concerns` en tiempo real.
  - Dada `AK-STATUS: done` y un verificador que rechaza, cuando termina, entonces se registra `status_mismatch` en la métrica del rol.
  - Dada una corrida sin línea `AK-STATUS`, cuando termina, entonces pasa al verificador y sube `missing_status_total{role}`.
- Fuera de alcance: checkpoints escritos por humanos (son comentarios, E7-S4).
- Estado (2026-10-17): implementada en la rama `e7s7` (ADR-0053, migración `20261017210000_run_checkpoints`). Los checkpoints se guardan en vivo; `blocked` reutiliza el camino de una verificación fallida con un veredicto `agent_blocked` (sin correr verificadores) y avisa con `run.agent_blocked`. El último checkpoint viaja en el handoff de E4-S4 (`Handoff::last_checkpoint`) y entra a L2 cercado cuando el wake no reanuda la sesión.

### E8 · Verificadores y objetivos

### E8-S1 · Framework de verificadores (hecha 2026-10-16, ADR-0042)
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

### E8-S7 · Endurecimiento de verificadores (hallazgos de QA de E8-S1) (hecha 2026-10-16, ADR-0042)
- Fase 1 / Sprint 4 · 5 puntos · Depende de: E8-S1. Requisito antes de usar `diff` o `github_checks` como verificación de un cambio R2.
- Rust, `crates/verifiers`, `crates/ak-worker`
- Alcance (QA del 2026-10-16, ADR-0042):
  - `diff` también compara el árbol de HEAD contra la base y une las listas (hoy, si el agente hace commit y después restaura el árbol de trabajo, el diff da 0 archivos).
  - `pin_bases` falla cerrado si la base tiene un gitlink (submódulo) bajo `forbidden_paths`.
  - Topes de tamaño robustos: un binario cuenta por bytes y un repo anidado nuevo cuenta sus archivos.
  - `github_checks` exige al menos un `success` o una lista de checks requeridos (que todo salga `skipped` no es verde) y verifica el `head_sha` del push del agente, no el último evento recibido.
  - El spec rechaza globs (`*?[`) en `forbidden_paths`.
  - Un issue que queda en `verifying` sin worker se recupera: verificación con lease o un reaper que la reencola.
- Criterios de aceptación: un test por vía de los seis puntos, que falle sin el fix.
- Estado (2026-10-17): implementada en la rama `e8s6` (ADR-0042 actualizado, migración `20261017120000_verification_leases`); cada vía con su test y prueba de mutación. Se llamó E8-S6 en la rama `e8s6` hasta el QA; se renumeró a E8-S7 porque E8-S6 es la revisión cruzada (fase 3).

### E8-S8 · Verificar lo publicado, no solo el árbol local (hallazgos de QA de E8-S7) (hecha 2026-10-17, ADR-0042)
- Fase 1 / Sprint 4 · 5 puntos · Depende de: E8-S7. Requisito antes de usar `diff` o `github_checks` para un cambio R2.
- Rust, `crates/verifiers`, `crates/store`
- Alcance (QA del 2026-10-16, riesgos pendientes en ADR-0042):
  - D1: el diff también compara la base contra el `after` de cada push propio de la corrida y falla cerrado si ese objeto no está en el repo local. Hoy un `commit --amend` después del push, otra rama, `stash` o un HEAD despegado esconden lo publicado.
  - D2: tope de bytes cambiados, además del de líneas. Hoy un archivo de 3 MB en una sola línea cuenta como 1 línea.
  - D3: `agent_pushes` ata el push a la corrida (ventana `[started_at, ended_at]` y la identidad de la corrida), no solo al tenant y al repo.
  - D4: los checks requeridos se atan al `app.id` que los publica, y `required_checks` es obligatorio para R2.
  - Menor: si el latido se pierde, se cortan los verificadores en curso.
- Criterios de aceptación: un test por vía, que falle sin el fix.
- Estado (2026-10-17): implementada en la rama `e8s8` (ADR-0042 actualizado); 13 mutaciones, todas detectadas.

### E8-S2 · Canary y rollback automático (R2) (hecha 2026-10-19, ADR-0058)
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
- Estado (2026-10-19): implementada en la rama `e8s2` (ADR-0058, migración `20261019130000_canary_credentials`). Verificador `kind = "canary"`: revisión fijada antes de la corrida, `rollout status`, ventana con probes y SLO (cliente de Prometheus de ADR-0026), `rollout undo --to-revision` sin humanos, credencial del broker atada al lease de verificación y eventos `deploy.healthy`/`deploy.rolled_back`/`deploy.rollback_failed` (el modelo del mundo los proyectará en E12-S5).

### E8-S3 · Objetivos y key results (hecha 2026-10-06, ADR-0026)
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

### E8-S4 · Planificación por objetivo (hecha 2026-10-17, ADR-0054)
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
- Insumo de diseño (2026-10-08, sin decidir; ideas de Cairn, `oritera/Cairn`, AGPL-3.0, sin tomar código): (1) separar "decidir qué explorar" (tarea de razonamiento barata, con un modelo chico y un estado compacto del objetivo, que emite intenciones) de "explorar" (corridas acotadas que devuelven un hecho tipado); encaja con el router de E11-S2. (2) El avance se mide en hechos estructurados (ver ADR-0037 y `AK-STATUS`), no en texto. (3) Como el planner crea trabajo futuro, aplica la regla de topes duros de ADR-0034 §7. Riesgo a cuidar: leer "el grafo completo" en cada razonamiento crece en tokens; el estado tiene que pasar por el compilador de contexto (E10-S1).

### E8-S5 · Cierre autónomo y merge (hecha 2026-10-16, ADR-0052)
- Fase 1 / Sprint 4 · 3 puntos · Depende de: E8-S1, E6-S2
- Rust, `crates/verifiers`, `crates/policy`
- Patrón: Specification
- Objetivo: que un agente pueda mergear y cerrar sin humanos cuando la política lo permite.
- Alcance: política de merge por repo y entorno (`policies/merge.cedar`): verificadores en verde + revisión por un agente de otro rol (opcional) → merge por el agente; el cierre del issue requiere merge confirmado por evento de la forja, no por el agente.
- Criterios de aceptación:
  - Dado un PR con verificadores en verde y política de auto-merge, cuando el agente mergea, entonces el issue pasa a `done` solo cuando llega `pull_request.merged` desde GitHub.
  - Dado un PR que toca rutas marcadas `human_review`, cuando se evalúa, entonces el merge queda bloqueado hasta revisión humana (esto es política, no R3).
- Fuera de alcance: —

### E8-S6 · Revisión cruzada con otro modelo (apagada por defecto)
- Fase 3 / Sprint 8 · 5 puntos · Depende de: E8-S1, E14-S5, E13-S2 · ADR-0036
- Rust, `crates/verifiers`, `crates/gateway`
- Patrón: Specification (verificador más), Proxy
- Objetivo: encontrar defectos que el modelo autor no ve, sin darle a un modelo poder de aprobar.
- Alcance: verificador `cross_review` configurable por rol y clase de riesgo; usa un modelo de otro proveedor u otra familia que el autor, por el gateway, con asiento en el ledger de la corrida; recibe diff, issue y veredictos previos; devuelve hallazgos con confianza; solo puede rechazar o pedir cambios; apagado por defecto y activado solo con resultado favorable de E13-S2.
- Criterios de aceptación:
  - Dado un rol sin `cross_review`, cuando se verifica, entonces no hay llamada al gateway ni asiento.
  - Dado `cross_review` activo y los demás verificadores en verde, cuando el revisor cruzado rechaza, entonces el issue vuelve a `queued` con sus hallazgos en L2.
  - Dado un verificador en rojo y el revisor cruzado que aprueba, cuando se compone el veredicto, entonces sigue en rojo.
  - Dado un revisor configurado con la misma familia de modelo que el autor, cuando se carga el rol, entonces falla la carga con un motivo claro.
  - Dada una acción R3, cuando el revisor cruzado aprueba, entonces sigue exigiendo aprobación humana.
- Fuera de alcance: que el revisor corrija el código.

### E9 · API y CLI

### E9-S1 · API con OpenAPI (hecha 2026-10-06, ADR-0021)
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

### E9-S2 · CLI `akctl` (hecha 2026-10-06, ADR-0024)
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

### E10-S1 · Compilador por capas (hecha 2026-10-06, ADR-0025)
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

### E10-S5 · Memoria sin LLM, con procedencia y recuperación en tres capas
- Fase 2 / Sprint 5 · 5 puntos · Depende de: E4-S4, E3-S1, E7-S7 · ADR-0037, ADR-0068 (implementación, rama `e10s5`)
- Rust, `crates/context`, `crates/store`, `crates/ak-worker`, `crates/api`, `crates/cli`
- Patrón: Memento, Just-in-time retrieval
- Objetivo: que la memoria se lea cuando hace falta, no en cada prefijo, sin gastar tokens en escribirla y sin que un dato de terceros se vuelva una instrucción persistente.
- Alcance: tabla `memory_entries` (tipada, con procedencia, vencimiento y `tsvector`); escritura sin LLM desde checkpoints, `AK-STATUS`, veredictos, handoffs y `needs_human`, más notas del agente vía `memory/outbox/` validadas al final de la corrida (máximo 5, topes de tamaño, `kind` permitido); redacción del entorno y reglas del escáner de secretos (una entrada con un secreto se rechaza entera); instantánea de solo lectura por `(rol, proyecto)` en el sandbox (`memory/index.md` + `memory/entries/<id>.md`, hasta 200 entradas); puntero en L2 de 300 tokens como máximo, con cerca; `akctl memory list|purge` y `GET /v1/memory`, `POST /v1/memory/purge` (`operate`, evento `memory.purged`); activación por rol con `[context] memory = true` (apagada por defecto).
- Criterios de aceptación:
  - Dado una corrida, cuando se inspecciona el prefijo, entonces el contenido de memoria no está en L0 ni L1 y L2 solo contiene el puntero entre cercas, con 300 tokens como máximo.
  - Dada una corrida que termina con un checkpoint y `AK-STATUS: done_with_concerns`, cuando el siguiente wake del mismo rol y proyecto arranca, entonces el índice tiene las dos entradas con procedencia `agent` y el detalle se lee solo si el agente abre el archivo.
  - Dado un agente que intenta modificar `memory/index.md` o una entrada, cuando escribe, entonces falla (solo lectura) y la base no cambia.
  - Dadas 8 notas en `memory/outbox/` en una corrida, cuando termina, entonces se ingresan 5 y se cuentan 3 descartes; una nota con un token que detecta el escáner se rechaza entera con `memory.rejected`, sin el contenido.
  - Dado un veredicto en rojo con la salida de un test, cuando se guarda, entonces la entrada tiene los checks y el motivo, no la salida cruda.
  - Dado `akctl memory purge --id <id>`, cuando se ejecuta con una key `operate`, entonces la entrada no aparece en la próxima instantánea, la fila conserva `purged_at` y existe `memory.purged` con el humano.
  - Dada una entrada vencida, cuando se arma la instantánea, entonces no está.
  - Dado un rol sin `memory = true`, cuando corre, entonces no hay directorio de memoria ni puntero en L2.
- Fuera de alcance: memoria compartida entre roles, búsqueda vectorial, resúmenes con LLM (ADR-0037) y promoción de memoria a skills o procedimientos sin revisión humana.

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

### E11-S1 · Arnés de loop propio (hecha 2026-10-20, ADR-0069; solo `anthropic_api`)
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
- Implementación (ADR-0069): arnés `own_loop` con la Messages API de Anthropic (streaming, `cache_control` en system y en el último mensaje, `defer_loading` + búsqueda), apagado salvo `[own_loop] enabled` en `policies/own_loop.toml` (protegido) y con el perfil en un rol (D6). Herramientas `Bash`/`Read`/`Write`/`Edit` en un servidor por corrida dentro del sandbox (bajo el relay en Docker, `Bash` por el hook de RTK), PEP en el host con el mismo `decide_hook` y el mismo log que la CLI, traza sintética con la forma de stream-json (mismo parser, recuperación y handoff). Criterios 2 y 3 cubiertos con una API falsa local; el 1 (Bedrock, OpenAI-compatible) queda para otra historia: `own_loop` con esos proveedores es `NotImplemented`.

### E11-S2 · Router de modelos (hecha 2026-10-20, ADR-0072; apagado por defecto)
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

### E11-S5 · Delegación medida de lecturas masivas
- Fase 3 / Sprint 8 · 5 puntos · Depende de: E14-S5, E11-S2, E13-S2 · ADR-0034
- Rust, `crates/gateway`, MCP del sandbox
- Patrón: Proxy, Strategy
- Objetivo: gastar menos tokens del modelo principal (y de la ventana de la suscripción) en leer código, solo si se demuestra que no empeora el resultado.
- Alcance: tool MCP `bulk_read` (archivos → resumen en viñetas con rutas) que llama al gateway con el token de la corrida; el modelo lo elige el router o es local; asiento en el ledger con `run_id`; apagada por defecto; se enciende por rol solo con un resultado favorable de E13-S2; opcionalmente, palanca del `QuotaGate` por encima del umbral de aviso.
- Criterios de aceptación:
  - Dado un `bulk_read`, cuando termina, entonces existe un asiento en el ledger con `run_id` y el modelo usado; sin asiento, la tool falla.
  - Dado el sandbox, cuando se revisa el egress, entonces `bulk_read` solo sale al gateway (ningún proveedor directo).
  - Dado el experimento de E13-S2, cuando se evalúa, entonces los tokens ponderados incluyen los del modelo delegado.
- Fuera de alcance: escribir código con un modelo que el agente no ve (el `code-write` de Spotify, descartado).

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

### E12-S1 · GitLab (hecha 2026-10-20, ADR-0071; merge autónomo en GitLab y proveedor real de tokens pendientes)
- Fase 2 / Sprint 6 · 5 puntos · Depende de: E1-S2, E6-S4
- Rust, `crates/ingress`, `crates/broker` (crate gitlab)
- Patrón: Message Translator, Adapter de forja
- Objetivo: paridad con GitHub sobre el mismo modelo canónico.
- Alcance: webhooks con token secreto, normalización de MR, pipeline, notes, deployments; tokens de proyecto o grupo con expiración desde el broker; mismo `CanonicalEvent`.
- Criterios de aceptación:
  - Dado cada fixture de GitLab, cuando se normaliza, entonces produce el mismo `kind` que su equivalente en GitHub.
  - Dado un pipeline fallido, cuando se procesa, entonces dispara el mismo flujo que `check_suite.completed` fallido (test de paridad).
- Fuera de alcance: GitLab self-managed con configuraciones especiales.

### E12-S2 · Enriquecimiento de incidentes (hecha 2026-10-20, ADR-0070)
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

### E12-S4 · Hooks salientes (hecha 2026-10-10, ADR-0032)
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
- Estado (2026-10-20): implementada en la rama `e12s5` (ADR-0067, migración `20261020180000_worldmodel`). Consumidor `worldmodel` en `ak-server`, reconstrucción con digest (`ak-server world-rebuild`), `AK-WORLD-ASSERT` validado por el worker → `world.asserted`/`world.assert_rejected`, extracto `dato:mundo` en L2 con `[context] world = true`, API `/v1/world/*` y `akctl world`. `world.query` interactiva espera las tools diferidas (E10-S3).

### E13 · Evals

### E13-S1 · Harness de evals (hecha 2026-10-20, ADR-0063)
- Fase 2 / Sprint 5 · 8 puntos · Depende de: E0-S5, E4-S2, E11-S1
- Rust, `crates/evals`
- Patrón: —
- Objetivo: medir cada palanca con el mismo set y la misma métrica.
- Alcance: set fijo en `evals/issues/`; matriz de perfiles (rol × arnés × proveedor × flags); ejecución en sandbox; recolección de tokens ponderados, éxito por verificadores, tiempo; reporte JSON y markdown en `docs/evals/`; comparación contra baseline; ejecución nocturna opcional.
- Criterios de aceptación:
  - Dado el mismo perfil y la misma semilla, cuando corre dos veces, entonces las métricas de tokens difieren < 10% (reproducibilidad razonable con modelos no deterministas).
  - Dado un reporte, cuando se genera, entonces incluye la diferencia porcentual contra `docs/evals/baseline.md` por rol.
- Fuera de alcance: evals de calidad subjetiva.

### E13-S2 · Experimentos A/B por rol (mecanismo hecho 2026-10-21, ADR-0073; sin datos reales)
- Fase 2 / Sprint 6 · 5 puntos · Depende de: E13-S1, E10-S6, E3-S3
- Operación con `crates/evals`; resultados en `docs/evals/`
- Patrón: Feature flag
- Objetivo: decidir con datos qué queda activado por defecto.
- Alcance: experimentos RTK on/off, Graphify on/off, TTL 5m/1h/auto, router estático vs modelo fijo, guarda de lecturas grandes on/off (E3-S6), delegación de lecturas on/off (E11-S5, con los tokens del modelo delegado) salida concisa on/off (regla en L0, ADR-0035 §3; sin reescribir el input) revisión cruzada on/off (E8-S6, defectos encontrados contra costo) y memoria on/off (E10-S5, ADR-0037); un documento por experimento con hipótesis, resultado y decisión; la decisión se aplica en `roles/*.toml` por PR.
- Criterios de aceptación:
  - Dado los nueve experimentos, cuando terminan, entonces cada uno tiene su documento con tokens ponderados por issue, tasa de éxito y la decisión tomada.
  - Dado una palanca sin mejora medible, cuando se decide, entonces queda apagada por defecto.
- Fuera de alcance: —
- Implementación (ADR-0073): experimentos por rol en `AK_EXPERIMENTS_FILE` (apagado sin la variable; borrador `policies/experiments.toml.example`); cada brazo es el rol con `overrides` (solo `context`, `max_read_lines`, `profiles`, `tools`) cargado como un rol, con `changes_l0` verificado contra la L0 compilada. Asignación determinista por hash de (experimento, issue) en `ak_domain::experiment`; cada corrida registra `runs.experiment`/`experiment_arm` (escritura única). Análisis puro `ak_ledger::experiments` sobre la función SQL `experiment_issues`: Wilson, Newcombe y bootstrap determinista del costo por issue entregado, mínimo de 100 issues cerrados por brazo; sin ganador claro, `keep_control`. `GET /v1/experiments[/{id}]`, `akctl experiments` y `akctl experiment show`. Los nueve documentos están en `docs/evals/experiments/` sin datos (solo el `claude` falso en tests y CI): el primer criterio queda pendiente de correr con el modelo real; RTK y TTL se miden con perfiles de `ak-evals` (no son del rol) y Graphify, delegación, salida concisa y revisión cruzada esperan sus historias.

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
