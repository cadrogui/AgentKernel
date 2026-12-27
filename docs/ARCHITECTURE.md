# Arquitectura de AgentKernel

Control plane para agentes de IA 100% autónomos que reciben objetivos medibles y deben cumplirlos, con el costo en tokens como función objetivo. La metáfora no es una empresa con organigrama, sino un sistema operativo con compilador JIT: el LLM es el intérprete lento para trabajo nuevo; todo lo recurrente se cristaliza en procedimientos deterministas.

## 1. Alcance

Dentro del alcance:
- Ingesta de eventos (GitHub, GitLab, Alertmanager/Grafana, hooks firmados, Slack, Teams).
- Decisión determinista de cuándo despertar a un agente, con qué contexto y con qué credenciales.
- Ejecución de agentes en sandbox con dos arneses (Claude Code headless y loop propio) y varios proveedores.
- Ledger de tokens, presupuestos y circuit breakers.
- Objetivos con key results medibles, verificadores y cierre autónomo.
- Aprobación humana solo para acciones irreversibles (R3).
- Cristalización de trabajo recurrente en procedimientos Limceron (fase 3).

Fuera del alcance (por ahora): billing para terceros, SSO, UI colaborativa, agentes conversacionales de propósito general.

## 2. Invariantes

Las ocho reglas están en `CLAUDE.md`. Resumen operativo:

| # | Invariante | Dónde se verifica |
|---|---|---|
| 1 | El plano de control nunca llama a un LLM ni construye prompts | CI (grep de dependencias y endpoints por crate) |
| 2 | Cero wakes sin trabajo accionable | `wakes_idle_total == 0`, soak test |
| 3 | Toda llamada a modelo deja asiento en el ledger | Decorador de medición obligatorio en `ExecutionPort` |
| 4 | L0 idéntica por rol | Hash de L0 en cada corrida |
| 5 | Credenciales efímeras y fuera del prompt | Broker + redacción + grep de trazas |
| 6 | Autonomía total salvo R3 | Cedar + PEP en sandbox |
| 7 | Políticas, procedimientos y precios por PR | CODEOWNERS + CI |
| 8 | RTK en sandbox | Telemetría de RTK por corrida |

## 3. Vista de componentes

```mermaid
flowchart TB
  subgraph EXT["Fuentes externas"]
    GH[GitHub / GitLab]
    MON[Alertmanager / Grafana]
    HK[Hooks firmados]
    SL[Slack]
    TM[Teams]
  end

  subgraph CP["Plano de control · Rust · ak-server"]
    ING[ingress]
    LOG[(event log)]
    RUL[rules]
    SCH[scheduler]
    POL[policy + broker]
    LED[ledger]
    WM[worldmodel]
    API[api]
    GWY[gateway LLM]
  end

  subgraph EP["Plano de ejecución · Rust · ak-worker"]
    SUP[supervisor]
    CTX[context]
    DRV[drivers]
    VER[verifiers]
    PRC[procedures]
  end

  subgraph PYT["Python"]
    TA[teams-adapter]
  end

  subgraph LC["Limceron"]
    BIN[binarios cristalizados]
  end

  subgraph UI["TypeScript"]
    DASH[ui]
  end

  subgraph PROV["Proveedores"]
    CLA[Claude: suscripción y API]
    CLD[Bedrock, Vertex, Foundry]
    OAI[OpenAI-compatible y local]
  end

  GH --> ING
  MON --> ING
  HK --> ING
  SL --> API
  TM --> TA --> API
  DASH --> API
  ING --> LOG --> RUL --> SCH
  WM --> SCH
  SCH --> SUP
  POL --> SUP
  POL -- tarjetas R3 --> API
  SUP --> DRV
  SUP --> PRC --> BIN
  WM --> CTX --> DRV
  DRV --> CLA
  DRV --> CLD
  DRV --> OAI
  BIN --> GWY
  GWY --> CLA
  GWY --> OAI
  DRV --> VER --> LOG
  DRV --> LED
  GWY --> LED
```

Para el MVP, `ak-server` y `ak-worker` son dos binarios de un monolito modular (ADR-0013). Los crates no se comunican por red entre sí; comparten Postgres y la cola de jobs.

## 4. Componentes, lenguajes y responsabilidades

| Componente | Crate / paquete | Lenguaje | Responsabilidad | Patrones | Fase |
|---|---|---|---|---|---|
| Dominio | `crates/domain` | Rust | Tipos, eventos canónicos, máquinas de estado (issue, run, approval, procedure), clases de riesgo | Tipos exhaustivos, State | 0 |
| Store | `crates/store` | Rust | sqlx, migraciones, repositorios, outbox transaccional, proyecciones | Repository, Outbox | 0 |
| Ingress | `crates/ingress` | Rust | Verificar firmas, normalizar payloads, idempotencia | Pipes & Filters, Message Translator, Idempotent Receiver | 1 |
| Reglas | `crates/rules` | Rust | Enrutar eventos, agrupar en ventanas, enriquecer incidentes en código | Content-Based Router, Aggregator, Content Enricher | 1–2 |
| Scheduler | `crates/scheduler` | Rust | Cola con leases, prioridad, bulkheads, agrupación por TTL de rol, "cero wakes sin trabajo" | Competing Consumers, Strategy (TTL) | 1–2 |
| Políticas y broker | `crates/policy`, `crates/broker` | Rust | Clasificar riesgo R0–R3, decidir con Cedar, saga de aprobación, credenciales efímeras | PDP/PEP, Specification, Process Manager, Object-capability | 1 |
| Ledger | `crates/ledger` | Rust | Uso canónico, tokens ponderados, precios versionados, presupuestos, circuit breaker | Append-only ledger, Token Bucket, Circuit Breaker | 1 |
| Modelo del mundo | `crates/worldmodel` | Rust | Grafo tipado (servicio, repo, entorno, deploy, incidente, decisión, procedimiento) proyectado desde el event log, con procedencia (§8.14, ADR-0067) | CQRS read model | 2 |
| API | `crates/api` | Rust (axum, utoipa) | Contrato OpenAPI para UI, canales y CLI; auth | Hexagonal (puerto primario) | 1 |
| Hooks salientes | `crates/hooks` | Rust (reqwest + rustls) | Entregar eventos `issue.*`, `run.*`, `approval.*`, `objective.*` a webhooks que registró un humano: firma HMAC, orden por suscripción, reintentos con backoff, DLQ, guarda SSRF (ADR-0032) | Transactional Outbox, Retry con DLQ | 2 |
| CLI | `crates/cli` (`akctl`) | Rust | Operación por la API v1 con una key, aprobaciones autenticadas, administración de keys con el rol administrativo, `policy check` para el PEP del sandbox (ADR-0024) | Command | 1 |
| Canal Slack | `crates/channels-slack` (binario `ak-slack`) | Rust (reqwest + tokio-tungstenite, Socket Mode; ADR-0027) | Tarjetas R3, comandos, digest, mapeo hilo↔issue; cliente de la API, sin base ni LLM | Adapter, Anti-corruption layer, Aggregator, Command | 1 |
| Canal Telegram | `crates/channels-telegram` (binario `ak-telegram`) | Rust (reqwest + tokio, Bot API; ADR-0033 §3, ADR-0061) | Solo avisos con el notificador común: `sendMessage`/`editMessageText` en texto plano a la allowlist de chats; cliente de la API con key `read` sin escrituras, sin base ni LLM | Adapter | 1 |
| Canal Teams | `python/teams-adapter` | Python (M365 Agents SDK, pydantic) | Lo mismo que Slack vía Adaptive Cards; habla con la API Rust | Adapter | 2 |
| Supervisor | `crates/supervisor` | Rust (bollard) | Sandbox por corrida, límites, egress allowlist, inyección de credenciales, RTK, trazas | Bulkhead, Supervision tree | 1 |
| Drivers | `crates/drivers` | Rust | `ExecutionPort`; arneses (Claude Code CLI, loop propio) × proveedores; decoradores de medición, presupuesto, reintento | Bridge, Adapter (anticorrupción), Decorator, Factory, Template Method, Null Object | 1–2 |
| Compilador de contexto | `crates/context` | Rust | Capas L0/L1/L2, presupuestos por capa, breakpoints de cache, skills por divulgación progresiva, handoff, Graphify | Builder, Chain of Responsibility, Memento, Strategy (render por proveedor) | 2 |
| Verificadores | `crates/verifiers` | Rust | CI (`github_checks`, `gitlab_checks`), comandos en sandbox (`command`), políticas de diff (`diff`), canary y rollback (`canary`), y entregables de auditoría (`findings`, motivo `invalid_findings`, ADR-0042) | Composite, Specification | 1–2 |
| Evals | `crates/evals` | Rust | Harness reproducible, matriz de perfiles, reportes | — | 0, 2 |
| Procedimientos | `crates/procedures` | Rust | Runner de binarios Limceron, pipeline de promoción, replay, detección de candidatos | State machine, Shadow/Canary | 3 |
| Gateway LLM | `crates/gateway` | Rust | Proxy OpenAI-compatible y Anthropic-compatible para procedimientos y plugins; medición, rate limit, breaker | Proxy, Rate Limiter | 3 |
| Host de plugins | `crates/wasm-host` | Rust (wasmtime) | Plugins de terceros con capacidades y límites | Microkernel, Capability | 4 |
| UI | `ui/` | TypeScript (React) | Dashboard, cola de aprobaciones, biblioteca de procedimientos | — | 3 |
| Arnés Agent SDK | `python/agent-sdk-harness` | Python | Solo si hacen falta tools o hooks en proceso | Bridge (implementación) | 4, opcional |

El gateway vive en el plano de control pero no viola el invariante 1: reenvía llamadas que inician los procedimientos y las mide; no construye prompts ni decide con un modelo.

## 5. Flujos clave

### 5.1 Evento → corrida → verificación

```mermaid
sequenceDiagram
  participant S as Fuente
  participant I as ingress
  participant L as event log
  participant R as rules
  participant Q as scheduler
  participant W as ak-worker
  participant D as driver
  participant V as verifiers
  participant G as ledger

  S->>I: webhook firmado
  I->>I: verificar firma, normalizar, dedupe_key
  I->>L: append(evento)
  L-->>R: notify (outbox)
  R->>R: enrutar, agrupar en ventana, enriquecer
  R->>Q: upsert issue + job (prioridad, rol, riesgo)
  Q->>Q: ¿accionable? ¿rol caliente? ¿cupo?
  Q-->>W: lease(job)
  W->>W: sandbox + credenciales efímeras
  W->>D: run(contexto L0+L1+L2, perfil)
  D-->>G: uso normalizado por turno
  D-->>W: resultado + handoff
  W->>V: verificar (tests, diff, CI, plan)
  V-->>L: append(run.finished, verdict)
  L-->>Q: cerrar issue o reprogramar
```

### 5.2 Acción R3 → aprobación → credencial

```mermaid
sequenceDiagram
  participant A as agente (sandbox)
  participant P as PEP (hook / interceptor)
  participant C as policy (Cedar)
  participant K as broker
  participant H as humano (Slack/Teams)
  participant Q as scheduler

  A->>P: tool call (p. ej. aws iam create-policy)
  P->>C: clasificar riesgo + autorizar
  C-->>P: R3: requiere aprobación
  P-->>A: bloqueado, emitir solicitud estructurada
  A->>Q: run termina con approval_request(hash del artefacto)
  Q->>H: tarjeta determinista (plan, diff, rollback, riesgo)
  H-->>Q: aprobar / rechazar / cambios (o timeout = rechazo)
  Q->>K: emitir credencial atada a approval_id (si aprobado)
  Q->>A: wake en frío con handoff + credencial efímera
```

La corrida nunca espera abierta. Esperar a un humano cuesta cero tokens.

### 5.3 Cristalización (fase 3)

```mermaid
flowchart LR
  T[≥3 trazas exitosas del mismo fingerprint] --> C[rol cristalizador escribe .lceron.md + tests]
  C --> B[limceron build + audit]
  B --> RP[replay contra event log]
  RP --> SH[shadow: en paralelo, sin efectos]
  SH --> CN[canary: X% de eventos reales]
  CN --> PR[promovido]
  PR -- entropy halt o verificador falla --> DE[desoptimizado: vuelve al agente]
```

## 6. Máquinas de estado

```mermaid
stateDiagram-v2
  [*] --> open
  open --> queued: accionable
  queued --> leased: lease
  leased --> queued: lease vencido o falla de infraestructura
  leased --> blocked: cancelación humana, lease agotado o PR cerrado en vuelta de revisión (ADR-0077)
  leased --> done: PR mergeado por humano durante vuelta de revisión (ADR-0077)
  leased --> paused: presupuesto agotado en la corrida
  leased --> verifying: run terminó
  leased --> waiting_approval: R3 solicitado
  waiting_approval --> queued: aprobado
  waiting_approval --> blocked: rechazado o timeout
  leased --> awaiting_tool: delegó una herramienta larga (E3-S4)
  awaiting_tool --> queued: la herramienta terminó, venció o se perdió
  awaiting_tool --> paused: pausa manual humana (RH-21)
  awaiting_tool --> blocked: cancelación humana (RH-21) o falla al guardar la rama del issue (repo_save_failed, ADR-0074)
  verifying --> done: verificadores ok o PR mergeado por humano antes de publicar (ADR-0077)
  verifying --> queued: falla recuperable, eventos nuevos durante la corrida o parada de emergencia (ReleaseLease, ADR-0075)
  verifying --> failed: intentos agotados
  verifying --> blocked: reentradas por eventos pendientes agotadas, secreto detectado, falla de push o PR cerrado (ADR-0074, ADR-0077)
  verifying --> merging: verificadores ok y el rol mergea solo (E8-S5)
  verifying --> awaiting_pr: verificadores ok y PR abierto en rol sin [merge] (ADR-0077)
  merging --> done: la forja confirma el merge (pr.closed con merged)
  merging --> blocked: PDP niega, forja rechaza, PR cerrado sin merge o sin confirmación
  merging --> queued: eventos nuevos mientras espera el merge
  merging --> blocked: reentradas por eventos pendientes agotadas
  awaiting_pr --> done: PR mergeado por humano (pr.closed con merged y self_actor = false)
  awaiting_pr --> blocked: PR cerrado sin merge, mergeado por self_actor o tope de vueltas de revisión
  awaiting_pr --> queued: revisión confiable o CI fallido (pr_review_rounds + 1)
  queued --> paused: breaker o presupuesto
  paused --> queued: reset
  blocked --> queued: humano reabre
  blocked --> done: PR reabierto y mergeado por humano tras pr_closed (ADR-0077)
```

```mermaid
stateDiagram-v2
  [*] --> candidate
  candidate --> shadow: build + audit + replay ok
  shadow --> canary: paridad en N eventos
  canary --> promoted: verificadores ok en ventana
  shadow --> retired: paridad insuficiente
  canary --> candidate: falla (deopt)
  promoted --> candidate: entropy halt o falla (deopt)
  promoted --> retired: reemplazado
```

Estados de `run`: `starting`, `running`, `awaiting_tool` (espera dentro de la corrida; sin uso: desde E3-S4 la corrida que delega una herramienta larga cierra `finished` con `outcome = awaiting_tool` y lo que espera es el issue, ADR-0057), `finished`, `failed`, `aborted_budget`. Estados de `approval`: `requested`, `approved`, `rejected`, `expired`, `superseded` (cambió el hash), `consumed` (entregada a una corrida: un solo uso, ADR-0062).

El primer diagrama es el del **Issue**; el **Job** tiene solo el ciclo del lease (ADR-0014). Implementación en `crates/domain` (E0-S3); los tests comparan cada máquina contra estas tablas.

Un estado es **terminal** si ninguna transición sale de él. La propiedad que se prueba (riesgo R8) es esa: desde un terminal, todo evento devuelve `InvalidTransition` y el estado no cambia.

| Entidad | Transiciones | Terminales |
|---|---|---|
| Issue | diagrama de arriba | `done`, `failed` (`blocked` y `paused` vuelven a `queued`; `merging → done` solo con el evento de la forja, ADR-0052; `awaiting_tool → queued \| blocked \| paused` solo por las funciones de `tool_jobs` o del operador humano `pause_issue`/`cancel_issue`, ADR-0057, ADR-0074, RH-21; `awaiting_pr \| leased \| blocked → done` solo con un `pr_watch` confirmado por merge humano, ADR-0077) |
| Job | `queued → leased`; `leased → completed \| failed \| cancelled` (`CompleteAwaitingTool`: completado delegando una herramienta larga, ADR-0057); `leased → queued` (lease vencido, `attempts + 1`); `leased → queued` (`Defer`: corrida cortada por la cuota de la suscripción, sin consumir intento; E4-S6, ADR-0033); `leased → failed` (lease agotado); `leased → cancelled` (cancelación humana o presupuesto); `queued → cancelled` (`Supersede`: absorbido por otro job del issue, sin cambiar el issue; ADR-0020) | `completed`, `failed`, `cancelled` |
| Run | `starting → running`; `running ⇄ awaiting_tool`; `running → finished`; `starting \| running \| awaiting_tool → failed \| aborted_budget` | `finished`, `failed`, `aborted_budget` |
| Approval | `requested → approved \| rejected \| expired \| superseded`; `approved → superseded \| consumed` | `rejected`, `expired`, `superseded`, `consumed` |
| Objective | `active → done` (todos los KR cumplidos, lo decide el código); `active → closed` (humano) | `done`, `closed` |
| Procedure | segundo diagrama | `retired` |

Evento del job → evento del issue: `lease` → `lease`; `completed` → `run terminó` (o `R3 solicitado` si la corrida salió pidiendo aprobación, o `herramienta delegada` → `awaiting_tool`, E3-S4); `failed` → `run terminó` (los verificadores cuentan el intento y deciden entre `queued` y `failed`); lease vencido, falla de infraestructura o `Defer` por cuota → `leased → queued`; lease agotado (`attempts == max_attempts`) y cancelación humana → `leased → blocked`; presupuesto agotado → `leased → paused` (ADR-0014, decisiones de E2-S3).

Pausas (ADR-0022, ADR-0060): `issues.pause_reason` (`budget_hard`, `no_progress`, `consecutive_failures`, `manual`) existe si y solo si el issue está `paused`, y no cambia mientras dura. `paused → queued` es del lado del dueño: `resume_budget_paused_issue` (presupuesto, cuando el SQL ve que ya alcanza) o `reset_issue_breaker` (humano, deja `breaker.reset`; no levanta una pausa `manual`). La pausa manual entra y sale solo por `pause_issue`/`resume_issue`, del operador humano (E7-S4). La aplicación no lo hace con un UPDATE.

Aprobaciones (riesgo R9): `approved` no es terminal. Si el hash del artefacto cambia, una aprobación `requested` o `approved` pasa a `superseded` y deja de autorizar credenciales; en un terminal el cambio de hash no hace nada. `expired` es el resultado del timeout y equivale a un rechazo: produce el mismo evento sobre el issue (`waiting_approval → blocked`) y nunca se aprueba después. Se distingue de `rejected` solo para auditar si decidió un humano o el reloj. Aprobar exige identidad humana y el mismo hash que se pidió aprobar. Una aprobación es de un solo uso (ADR-0062): el worker la reclama al empezar el wake (`approved → consumed`, atada a esa corrida) y solo esa corrida la recibe en `pep.json` y puede pedir con ella una credencial R3; un intento posterior con el mismo hash pide aprobación nueva.

## 7. Modelo de datos

Postgres único. Todas las tablas llevan `tenant_id` desde el día 1 (RLS en fase 4).

| Tabla | Campos clave |
|---|---|
| `events` | id, tenant_id, seq (global, sin huecos: lo asigna `append_event()` bajo el lock de `event_seq`), source, kind, dedupe_key (único por tenant), subject jsonb, payload jsonb, raw_ref, correlation_id, occurred_at, received_at. Append-only: la aplicación entra como el usuario LOGIN `agentkernel_app`, sin INSERT, UPDATE, DELETE ni TRUNCATE sobre `events` ni UPDATE sobre `event_seq`; escribe solo con `append_event()` (SECURITY DEFINER, `search_path` fijo). Un trigger impide UPDATE/DELETE/TRUNCATE también al dueño. `append_event()` escribe también la fila de `outbox` en la misma transacción |
| `issues` | id, tenant_id, objective_id, title, body, state, priority, risk_class, fingerprint, role, attempts, created_from_event, correlation_id, last_event_seq, handled_seq (E2-S5: hay evento nuevo si `last_event_seq > handled_seq`), requeue_reason (motivo de la última vuelta a `queued`; se consume al crear el job), max_attempts, pending_reentries, max_pending_reentries (topes que impone el repositorio), block_reason (si y solo si `blocked`), pause_reason (si y solo si `paused`), breaker_reset_at (último reset humano del breaker; solo lo fija `reset_issue_breaker`) |
| `objectives` | id, tenant_id, title, description, owner_role, status, deadline |
| `key_results` | id, objective_id, metric, target, current, source (verifier / prometheus / forge), updated_at |
| `jobs` | id, tenant_id, issue_id, role, state, priority, lease_until, worker_id, attempts, max_attempts, not_before, coalesce_key, trigger (`event` \| `requeued`), trigger_seq, requeue_reason, handled_seq_before. A lo sumo un job `queued` y uno `leased` por issue (índices únicos parciales): el que está en cola espera a que termine el arrendado (E2-S2). `not_before` es el cierre de la ventana de coalescing de lo que cubre. `priority` es la prioridad del issue/objetivo; la prioridad efectiva la calcula SQL en el checkout (`job_effective_priority`, E2-S4, ADR-0031) |
| `objectives` | id, tenant_id, title, description, owner_role, status (`active`/`done`/`closed`), deadline, stall_after_runs (5), stall_after_days (7), runs_without_progress, last_progress_at, stalled_at, created_by, closed_by, ended_at. Crear, agregar KR y cerrar solo por `create_objective`/`add_key_result`/`close_objective` (SECURITY DEFINER, solo `agentkernel_operator`, nunca la aplicación: humano). La app actualiza solo progreso y estado; un trigger exige nacer activo, definición inmutable, `done` con todos los KR cumplidos, `closed` solo humano, contadores que no se reinician sin progreso y fechas que no van al futuro (ADR-0026) |
| `key_results` | id, tenant_id, objective_id, position (orden de alta), metric, comparator (`<`,`<=`,`>`,`>=`,`==`), target, source (verifier / prometheus / forge), query (métrica local, PromQL o consulta a la forja), current, met (lo calcula el código; un CHECK verifica que coincida), measured_at, last_error. La app actualiza solo la medición |
| `objective_plans` / `planned_issues` | Planificación por objetivo (E8-S4, ADR-0054): plan = issue del planner, `seq` (la base numera, ≤ 20), trigger, trigger_event_id, status (`pending`/`planned`/`failed`), issues_created; issue planificado = plan, position, depends_on (issues del mismo plan), released_at. La app inserta y cierra; guardas de techos, profundidad 1 e inmutabilidad, sin DELETE |
| `jobs` | id, tenant_id, issue_id, role, state, priority, lease_until, worker_id, attempts, max_attempts, not_before, coalesce_key, trigger (`event` \| `requeued`), trigger_seq, requeue_reason, handled_seq_before. A lo sumo un job activo (`queued` o `leased`) por issue (índice único parcial) |
| `runs` | id, tenant_id, job_id, issue_id, role, worker_id, profile (harness, provider, model), state, session_ref, l0_hash, handoff jsonb (≤ 64 KiB), wake_mode/wake_reason (resume vs handoff, ADR-0051), workspace_run_id (directorio que reanuda), session_ref (id de la CLI, formato acotado), context_tokens, base_pins (bases del `diff`, ADR-0042), trace_ref, issue_state_at_start, progressed (NULL mientras el issue está en `verifying`; se fija una vez al cerrar el ciclo, `runs_guard`), started_at, ended_at, outcome, spool_ref, driver_outcome (motivo fino: `completed`, `oom`, `timeout`...), sandbox (`host`/`docker`), sandbox_pgid, sandbox_container, sandbox_released_at (ADR-0019: qué matar de la corrida vive acá, no en el spool), declared_status y declared_reason (la línea `AK-STATUS` del texto final, de escritura única con la corrida abierta; E7-S7, ADR-0053) |
| `run_checkpoints` | id (identity), tenant_id, run_id, issue_id, seq (1..20, último + 1), text (1..200 caracteres, sin controles), created_at. Una fila por `AK-CHECKPOINT` aceptado, escrita con la corrida abierta y con su `run.checkpoint` en la misma transacción (`Scheduler::record_checkpoint`). Append-only también para el dueño; la app: SELECT e INSERT (E7-S7, ADR-0053) |
| `provider_quota` | tenant_id, profile, limit_type (PK), status (`allowed` \| `allowed_warning` \| `rejected`), utilization (0..1, opcional), resets_at, observed_at, run_id, cost_ewma (jsonb rol → EWMA estimada del delta de utilización por corrida). Última observación por ventana; solo la reemplaza una más nueva (guarda). La app: SELECT, INSERT y UPDATE por columna (E4-S6, ADR-0033 §1, ADR-0035 §1) |
| `role_holds` | id, seq (identity), tenant_id, role, profile, reason (`quota` \| `usage_limit` \| `release`), min_priority (0..4; el trabajo con `job_severity` menor espera), until, backoff_step, run_id, details, created_at. Append-only: vale la fila más nueva del rol; `release` (min_priority 0) la levanta. `job_dispatchable` excluye lo cubierto por un hold vigente y, tras un hold vencido sin observación posterior, deja un solo job arrendado por perfil (sonda, ADR-0034 §3). La app: SELECT e INSERT |
| `ledger_entries` | id, tenant_id, run_id (FK a `runs`), role, profile, provider, model, input_tokens, cache_write_tokens, cache_write_ttl, cache_read_tokens, output_tokens, weighted_tokens, cost_micros, price_version, rtk_bytes_saved (E3-S3, ADR-0029: solo en el primer asiento de la corrida; bytes ≈ tokens de RTK × 4), recorded_at. La aplicación solo tiene SELECT e INSERT |
| `budgets` | tenant_id, scope_kind (tenant/objective/role/procedure), scope_id, period (day/month UTC), limit_weighted, limit_cost_micros, soft_pct (80), hard_pct (100), updated_by. Consumo y nivel por SQL desde el ledger (`budget_spent`, `budget_level`). La aplicación solo lee; escribe `set_budget` (rol `agentkernel_operator`, con humano) |
| `role_pauses` | tenant_id, role, reason (token_spike/consecutive_failures/subscription_quota/manual), paused_at, resets_at (solo cuota), run_id, details, cleared_at, cleared_by. La aplicación solo inserta; levanta `reset_role_breaker` (humano, solo el breaker), `resume_role` (humano, solo `manual`; ADR-0060) o vence `resets_at` |
| `tool_jobs` | Herramientas largas (E3-S4, ADR-0057, RH-21): id, tenant_id, issue_id, run_id (único: la corrida que la delegó, terminada `awaiting_tool`), role, job_ref (`lt-` + 16 hex del hash), name (entrada de `policies/long_tools.toml`), command (redactado, ≤ 4000), artifact_hash, rtk_filter, worker_id, spool_ref, timeout_secs (1..7200), grace_secs, state (`queued`, `running`, `completed`, `timed_out`, `lost`, `failed`), requested_at, started_at, expires_at, ended_at, container (`ak-tool-<id>`), exit_code (solo `completed`), summary (≤ 50 líneas, 8 KiB), summary_lines, log_ref (`traces/<tenant>/tools/<id>.log`), log_bytes, log_truncated, recall_hash, detail. Una viva por issue. La app solo lee; pide con `request_tool_job` (≤ 10 en una ventana de 24 h por issue, sin reiniciarse intercalando corridas sin herramienta, 54000), arranca con `start_tool_job`, cierra con `complete_tool_job` (solo el worker dueño, idempotente) y vence con `expire_tool_jobs`/`lose_worker_tool_jobs`; cerrar reencola el issue (`tool_completed`) y emite `tool.completed` (kind reservado). Pausar (`pause_issue`) o cancelar (`cancel_issue`, operador humano) desde `awaiting_tool` cierra la herramienta viva como `lost` y emite `tool.completed`. Guarda para el dueño también: aristas, pedido inmutable, sin DELETE |
| `approvals` | id, tenant_id, issue_id, run_id (único), role, env, tool, input jsonb (≤ 16 KiB), subject, risk_reason, artifact_hash, confirm_text, summary jsonb, state, requested_at, expires_at, decided_at, decided_by, decided_key_id, decision (`approve`/`reject`/`changes_requested`), comment, use_by, superseded_by, consumed_at, consumed_run_id. Una viva (`requested`/`approved`) por issue; `claim_approval_for_run` (app) la entrega a una corrida viva del issue posterior a la decisión y dentro de `use_by` (`consumed`, `approval.consumed`; ADR-0062). `credentials_issued.approval_hash` ata una R3 al hash aprobado, al mismo motivo R3 y a `expires_at ≤ use_by`. La app solo lee; pide con `request_approval` (corrida terminada `awaiting_approval` con handoff), decide con `decide_approval_with_key` (secreto de la key, humano = owner; sin `approve` audita `approval.decision_denied`) y vence con `expire_approvals` (reloj de la base). Guarda para el dueño también: aristas de §6, pedido inmutable, sin DELETE. Salir de `waiting_approval` es solo de estas funciones (E6-S3, ADR-0047) |
| `api_keys` | id, tenant_id, prefix (16 hex, público, único), secret_sha256 (nunca el secreto), owner (humano dueño), label, scopes (`read`/`operate`/`approve`), created_at, revoked_at, revoked_by. La aplicación solo tiene SELECT; crear y revocar van por `create_api_key`/`revoke_api_key` (SECURITY DEFINER, eventos `api_key.created`/`api_key.revoked`), ejecutables solo por el rol administrativo `agentkernel_admin`, que no tiene ningún otro privilegio (ADR-0024); un trigger exige nacer vigente y que lo único que cambie sea la revocación, sin vuelta atrás (ADR-0021) |
| `credentials_issued` | id, tenant_id, run_id, approval_id, name, kind, provider, scope jsonb, risk, policy_digest, policies, issued_at, expires_at, revoked_at, revoke_reason. Nunca el secreto. La aplicación solo lee; emite con `issue_credential` (tipo, scope, riesgo y TTL de `credential_catalog`, nunca del llamador; corrida activa, política cargada, vence antes que la corrida y ≤ 60 min, R3 solo con `credential_approval_is_valid`) y revoca con `revoke_credential`/`revoke_run_credentials`; un trigger revoca al terminar la corrida. Tope de 16 emisiones por corrida (E3-S2, ADR-0048). Eventos `credential.issued|revoked` y `broker.denied`, reservados a la base (E6-S4, ADR-0043) |
| `merge_requests` | id, tenant_id, issue_id, run_id (corrida verificada), repo y head_sha (de la evidencia del `github_checks`), pr_number, state (`pending`, `awaiting_review`, `requested`, `merged`, `blocked`, `superseded`), reason, attempts, next_attempt_at, event_cursor, decision, requested_at, confirm_event_id. Uno vivo por issue. `merged` exige un `pr.closed` de GitHub con `merged` del mismo repo, PR y commit; sin DELETE; la app: SELECT, INSERT y UPDATE por columna (E8-S5, ADR-0052). `credentials_issued.merge_request_id` ata la credencial del merge al pedido (`issue_merge_credential`) |
| `credential_catalog` | name, kind, provider, risk, reason, ttl_secs, env_var, scope, updated_by, updated_at. La escribe solo `agentkernel_admin` (`set_credential_spec`/`remove_credential_spec`, vía `akctl credentials sync` desde `policies/credentials.toml`; un archivo vacío exige `--allow-empty`); la app solo lee. `env_var` fuera de la lista negra (`credential_env_var_allowed`); un cambio o una baja revoca lo vigente con ese nombre (E3-S2, ADR-0048). Eventos `credential.catalog_set|catalog_removed` (E6-S4, ADR-0043, QA D1) |
| `roles` | name, charter_ref, tools jsonb, skills jsonb, model_defaults, ttl_policy, budget_defaults, capabilities |
| `policy_versions` | id, git_sha, digest, policies, loaded_at (append-only, E6-S2) |
| `procedures` | id, name, fingerprint, source_ref, binary_ref, state, capabilities jsonb, stats jsonb |
| `wm_nodes`, `wm_edges` | grafo tipado, reconstruible desde `events` |
| `outbox` | event_id, tenant_id, seq, created_at, published_at, publish_count. Lo escribe `append_event()` en la transacción del evento; el relay `publish_outbox(n)` (SECURITY DEFINER) hace `NOTIFY ak_events` y marca `published_at` en una transacción. La aplicación solo lee; nadie despublica ni borra (trigger) |
| `event_consumptions` | consumer, event_id, consumed_at (lo pone la base), outcome (obligatorio, una sola vez). Idempotencia de los consumidores del bus por `(consumer, event_id)`; el router guarda su decisión en `outcome` (con `table`, la huella de su tabla). La aplicación solo lee; consume con `consume_event(consumer, event_id, outcome)` (SECURITY DEFINER), que además deja el evento de auditoría `bus.consumed` en el log, sin outbox (ADR-0031) |
| `hook_subscriptions` | id, tenant_id, name (único; da la variable del secreto `AK_OUTHOOK_SECRET_<NOMBRE>`), url (http/https sin credenciales ni fragmento), kinds (exactos o `familia.*` de issue/run/approval/objective), from_seq (solo eventos posteriores al alta), created_by, created_at, disabled_at, disabled_by. La aplicación solo lee; crear y deshabilitar van por `create_hook_subscription`/`disable_hook_subscription` (SECURITY DEFINER, eventos `hook_subscription.created|disabled` sin la URL), ejecutables solo por `agentkernel_admin` (ADR-0032). Nace habilitada y solo se deshabilita, sin vuelta atrás |
| `hook_deliveries` | id, subscription_id, event_id (único por suscripción), tenant_id, seq, state (`pending` \| `delivered` \| `dead`), attempts, next_attempt_at, leased_until, last_status, last_error (≤ 500, sin URL), created_at, finished_at. La crea el consumidor `hooks.outbound`; la guarda de INSERT exige que el evento sea del tenant, coincida con los kinds, sea posterior a `from_seq` y nazca pendiente; la de UPDATE, intentos de a uno y `delivered`/`dead` finales. La aplicación: SELECT, INSERT y UPDATE por columna, nunca DELETE |
| `issue_events` | issue_id, event_id, tenant_id, seq, action (`create` \| `update` \| `annotate`), rule, coalesce_key, window_secs, summary jsonb, job_id (job que lo cubre), severity (0..3) y human_mention (los decide el router; entran en la prioridad del job, E2-S4). Relación explícita evento ↔ issue ↔ job (E2-S1/E2-S2, ADR-0020): un `create`/`update` sin job es trabajo pendiente aunque su `seq` sea viejo. La aplicación: SELECT, INSERT, UPDATE(job_id), con guardas de coherencia |
| `issue_fingerprints` | seq (identity), id, tenant_id, issue_id, fingerprint, linked_by (`^[a-z][a-z0-9_.:-]{0,63}$`), run_id, linked_at. Huellas adicionales por issue sin pisar `issues.fingerprint` (T-17a, ADR-0074 §5.4). Append-only también para el dueño (`BEFORE UPDATE OR DELETE` + `BEFORE TRUNCATE`) y con guarda `BEFORE INSERT` que exige reclamo previo en `issue_active_fingerprints`; la aplicación solo lee y vincula vía `link_issue_fingerprint(run_id, worker_id, fingerprint, linked_by)` (SECURITY DEFINER, exige lease de verificación vivo, issue en `verifying`, huella de PR `github:pr:<repo>#<n>` / `gitlab:pr:<repo>#<n>` con `<repo> = runs.workspace_repo`, idempotente, tope 8 por issue, evento reservado `issue.fingerprint_linked`; el envoltorio `issues::link_fingerprint` usa savepoint y debe ser la última operación con candados de su transacción o ir en tx propia por `event_seq`). Unicidad global de huellas activas con `issues.fingerprint` garantizada por `issue_active_fingerprints (tenant_id, fingerprint PRIMARY KEY)` (también con `BEFORE TRUNCATE`) sincronizada por trigger (`issues.id` y `tenant_id` inmutables) |

`issue_is_actionable(issues)` es la función SQL de E2-S5 (ADR-0003): sin job activo y con evento nuevo (`open` o `queued`; por contador o por una fila de `issue_events` sin job) o con `requeue_reason` (`queued`). El scheduler crea jobs a partir de ella y, para un issue `leased` con eventos sin job, el job que espera detrás (E2-S2).
`issues.objective_id` referencia `objectives`; al crear el issue, el objetivo debe ser del tenant y estar activo, y la app no puede cambiar el vínculo después (E8-S3).

`issue_is_actionable(issues)` es la función SQL de E2-S5 (ADR-0003): sin job activo y con evento nuevo (`open` o `queued`) o con `requeue_reason` (`queued`). El scheduler crea jobs a partir de ella.

## 8. Contratos

### 8.1 Evento canónico

```text
CanonicalEvent {
  id, tenant_id, source: github|gitlab|alertmanager|grafana|hook|slack|teams|internal,
  kind: "pr.opened" | "check_suite.completed" | "alert.firing" | ...,
  dedupe_key, correlation_id, occurred_at,
  subject: { repo?, pr?, issue?, service?, env?, fingerprint?, self_actor? },
  payload: jsonb (normalizado, sin el payload crudo),
  raw_ref: puntero al payload crudo en object store
}
```

Implementación del ingress (E1-S2..S4, ADR-0023): `ak-server` monta `crates/ingress` bajo `/hooks` (`github`, `gitlab`, `generic/{source}`, `alertmanager`, `grafana`). GitHub usa HMAC `X-Hub-Signature-256` en tiempo constante y `dedupe_key = github:delivery:<X-GitHub-Delivery>`. GitLab (E12-S1, ADR-0071) usa `X-Gitlab-Token` en tiempo constante, `dedupe_key = gitlab:delivery:<object_kind>:<Idempotency-Key o X-Gitlab-Event-UUID>` y produce los mismos `kind` y campos que GitHub (tabla de equivalencias en ADR-0071). Los hooks genéricos usan HMAC sobre `timestamp.nonce.cuerpo`, una ventana de ±5 min, el nonce como `dedupe_key` (409 si se reusa) y JSON Schema por `kind`; los rechazos de un emisor autenticado quedan como `hook.rejected`. Las alertas se autentican con Bearer, llevan `subject.fingerprint` estable (etiquetas sin `severity`) y producen `alert.firing`, `alert.repeated` y `alert.resolved` con `escalated`. `subject.self_actor = true` marca el eco de la identidad de la plataforma: solo GitHub y GitLab lo ponen, después de verificar la firma o el token, a partir de `sender.login` o del id de la app (`AK_GITHUB_SELF_LOGINS`/`_APP_IDS`) o del usuario de GitLab (`AK_GITLAB_SELF_USERNAMES`/`_USER_IDS`), y nunca lo copian de un campo del payload. Hooks genéricos y alertas no lo ponen. El router no asocia esos eventos a issues. Respuestas: 401 sin autenticación (nunca 404), 400 mal formado, 413 cuerpo grande, 202 nuevo, 200 duplicado. `raw_ref` es `sha256:<hex>` del cuerpo mientras no haya object store.

### 8.2 Uso canónico

```text
Usage {
  input_tokens, cache_write_tokens, cache_write_ttl: 5m|1h|none,
  cache_read_tokens, output_tokens, provider_cost_micros?: Option
}
weighted = input + 1.25·cache_write_5m + 2.0·cache_write_1h + 0.1·cache_read + r_out·output
r_out = precio_output / precio_input del modelo (tabla versionada)
```

Los tokens ponderados son la métrica canónica (ADR-0010). El costo en dinero se deriva y depende del proveedor; en local es cero pero los tokens se miden igual.

Implementación (E5-S1, E4-S2): `ak-ledger` calcula con aritmética entera (precios en micro-USD por MTok, `r_out` como fracción exacta, redondeo a la mitad hacia arriba) y el asiento congela `price_version` (el `git_sha` de `policies/prices.toml`). Si el `Usage` trae `provider_cost_micros` (la suscripción informa 0 por ser tarifa plana), ese costo manda sobre la tabla. Como `Usage` tiene un solo TTL, una corrida se asienta como un registro por modelo y TTL de escritura (`ak_drivers::ledger_drafts`); una corrida sin uso medido produce igual un asiento en cero. Un modelo sin precio en la tabla se asienta igual, marcado `unpriced` (tokens crudos, `r_out` máximo de la tabla, `cost_micros` NULL salvo costo del proveedor): `price` nunca descarta un borrador.

### 8.3 Puerto de ejecución

```text
trait ExecutionPort {
  fn capabilities(&self) -> Capabilities;      // cache_ttl_1h, tool_search, context_editing, memory_tool, logprobs...
  fn run(&self, job: RunRequest) -> RunResult;  // RunResult incluye Usage por turno, handoff, artefactos, intents bloqueados
}
```

`RunRequest` lleva el tope de tiempo, un `spool_dir` opcional (el arnés deja `stream.jsonl` redactado; `ak_drivers::usage_from_stream` reconstruye el uso), una `CancelFlag` (si el worker pierde el lease, la activa y el arnés mata el sandbox; la corrida termina `Failed(Cancelled)` con el uso medido, ADR-0018), los `mounts` del sandbox y `on_spawn`, por donde el arnés avisa qué matar (`SandboxHandle`) apenas lanza.

Dónde corre la CLI lo decide un `Launcher` (ADR-0019): `HostLauncher` (grupo de procesos del host) o `ak_supervisor::DockerLauncher` (contenedor por corrida). `finish` informa `oom_killed` → `Failed(OutOfMemory)`, motivo `oom`.

Decoradores (E4-S3, ADR-0030): el worker no llama al perfil directo sino a `ExecutionStack`, cadena fija `MeteringDecorator` (asiento siempre por un `LedgerSink`; único productor de `MeteredRun`, el tipo que acepta el worker) → `TelemetryDecorator` → `BudgetGuardDecorator` (`BudgetGate::remaining`, chequeo previo y corte al cerrar el turno que agota el presupuesto: `RunOutcome::AbortedBudget` con handoff) → `RetryDecorator` (`Api{overloaded|server_error}` → `RunResult::retry` + handoff; nunca reintenta dentro de la corrida) → `HandoffDecorator` (toda corrida sale con handoff, E4-S4, ADR-0051) → `RedactionDecorator` → perfil. `RunRequest::on_turn` recibe cada turno del loop principal al cerrar (tool_result siguiente, mensaje nuevo o `result`).

Bridge: `Harness { ClaudeCodeCli, OwnLoop }` × `ProviderAdapter { Subscription, AnthropicApi, Bedrock, Vertex, Foundry, OpenAICompat, Local }`. La fábrica rechaza combinaciones inválidas (suscripción solo con la CLI y solo para el tenant interno). Implementadas hoy: CLI × {suscripción, API de Anthropic} y loop propio × API de Anthropic (ADR-0069, apagado salvo `[own_loop] enabled` en `policies/own_loop.toml`); el loop propio con Bedrock, Vertex, Foundry, OpenAI-compatible o local es `NotImplemented`.

Implementados: CLI + `Subscription` (E4-S5) y CLI + `AnthropicApi` (E4-S7, ADR-0059), el perfil del failover crítico. El perfil API declara `api_key_credential` (credencial del broker con `kind = "anthropic_api_key"`): el worker la pide solo en corridas de ese perfil y la inyecta como `ANTHROPIC_API_KEY`. `ProviderAdapter::admits_credential` filtra en el arnés lo que llega del broker: la suscripción nunca admite un nombre que cambie de proveedor. La API saca del entorno el login de la suscripción (`CLAUDE_CODE_OAUTH_TOKEN`) y se valoriza con la tabla de precios. Cuándo corre por la API lo decide el SQL del checkout (`quota_failover_denial` dentro de `job_dispatchable`): solo un job `critical` con el hold de cuota `exhausted`, con perfil API, con presupuesto que cubra la estimación y dentro de `max_runs_per_hold` por tramo de hold. La corrida queda con `runs.profile = {name, reason: "quota_failover"}`, una fila en `quota_failovers` y `quota.failover`.

### 8.4 Handoff (Memento)

```text
Handoff {
  issue_id, run_id, done: [..], pending: [..], decisions: [..],
  files_touched: [..], next_step, blockers: [..], budget_used
}
```

Máximo 2.000 tokens (`HeuristicEstimator` sobre el JSON compacto; `Handoff::fit` recorta antes de guardar). Toda corrida lo deja en `runs.handoff` (E4-S4, ADR-0051), por extracción determinista del transcript: `files_touched` (rutas de `Edit`/`Write`/`MultiEdit`/`NotebookEdit`), `done` (resumen final del agente sin líneas `AK-NEEDS-HUMAN` y tareas completadas del último `TodoWrite`), `pending` (el resto del `TodoWrite`), `blockers` (motivo de la falla y de los cortes de presupuesto o reintento, que se suman), `next_step`, `budget_used` (tokens ponderados) y `retry {reason, profile}`. `decisions` queda vacío (sin fuente determinista). Entra en L2 (`dato:handoff`, sin los ids) solo en el wake siguiente que empieza sesión nueva; si reanuda, no, y tampoco tras un reset humano del breaker (`WakeCause::carries_handoff`, H20: el handoff es el de la corrida en bucle).

### 8.5 Paquete de incidente (Content Enricher, sin LLM)

```text
IncidentPackage {
  alert: { name, severity, fingerprint, labels, since },
  recent_deploys: [..], commits_since_last_healthy: [..],
  metrics_snapshot: {..}, log_errors_deduped: [..] (≤ 50),
  runbook_ref?, related_incidents: [..]
}
```

Máximo 4.000 tokens; se construye en menos de 10 segundos.

Implementación (E12-S2, ADR-0070): `crates/enricher` (`ak-enricher`, plano de control). El worker lo arma en el primer wake de un issue cuyo evento de origen es `alert.firing` (Alertmanager o Grafana) si el rol tiene `[context] incident = true`, lo guarda en `incident_packages` (uno por issue) y lo reusa después; va en L2 como `dato:incidente` (prioridad 140). Deploys e incidentes salen del modelo del mundo (§8.x, ADR-0067), los cambios de los `push` del repo del servicio (`built_from` o `subject.repo`) desde el último deploy sano, la métrica de `query_range` sobre la expresión del `generatorURL` (≤ 5 series resumidas) y los logs de Loki (500 líneas → ≤ 50 grupos con contador). Plazo total 8 s (llamadas en paralelo, 4 s cada una); texto de terceros limpiado → redactado → recortado → cercado; recorte por tokens con `HeuristicEstimator`.

### 8.6 Worker y verificador mínimo (esqueleto, ADR-0018)

```text
vuelta: reap_expired → schedule_actionable → [tope diario] → checkout_for_roles(roles cargados − pausados)
corrida: start_run → cwd AK_WORKSPACES_DIR/<run_id> (.home aislado) + spool AK_WORKSPACES_DIR/.spool/<run_id> (0700, input/ con prompt)
         → perfil (plan de reintento de la corrida anterior o el primero; runs.profile)
         → sesión (E4-S4): decide_session → runs.wake_mode/wake_reason; resume = cwd/.home de la sesión + --resume, fresh = handoff anterior en L2
         → contexto (E10-S1): compilar L0/L1/L2, runs.l0_hash, input/l0_l1.txt + L2 por stdin (si no compila: ContextError)
         → heartbeat ttl/3 ∥ ExecutionStack::run en spawn_blocking (medición → telemetría → presupuesto → reintento → handoff
           → redacción → Profile::run, timeout del rol; launcher host o docker; on_spawn → runs.sandbox_*; el arnés escribe stream.jsonl;
           la medición: ledger_drafts → usage.json → append_run_once con reintentos, siempre) → runs.session_ref/context_tokens,
           runs.handoff (Handoff::fit ≤ 2.000 tokens), runs.driver_outcome
         → [Pause → role.paused] → finish(JobOutcome) → verificar
vuelta: recover → relay del outbox + router (catch_up, tabla de AK_ROUTING_FILE) → reap_expired → schedule_actionable → checkout_capped …
recover (cada vuelta y al arrancar, solo spool_ref propio): reconciliador de contenedores ak.owner sin corrida viva
         · nunca corridas vivas · sandbox de runs (pgid o contenedor) muerto confirmado (kill/rm si vive) → sandbox_released_at
         → asiento = máx(usage.json, stream) por modelo (idempotente) → al arrancar, cerrar las propias como InfraFailure
JobOutcome: Completed|MaxTurns → Completed · AbortedBudget → AbortedBudget · retry (529, 5xx) → ProviderUnavailable
            (= InfraFailure + jobs.not_before con backoff; agotado → blocked/provider_unavailable)
            · falla al sincronizar o clonar el repo (ADR-0074 §3) → RepoUnavailable
            (= mismo trato que ProviderUnavailable: sin breaker, jobs.not_before con backoff; agotado → blocked/repo_unavailable)
            · falla al guardar la rama del issue al espejo al cierre de corrida (ADR-0074 §4) → RepoSaveFailed
            (= cierre dedicado `finish_repo_save_failed`: job failed sin reintento, issue blocked/repo_save_failed, evento `repo.save_failed` sin texto de git, cuenta para el breaker; gana sobre cualquier otro resultado y salta verificación; `runs.workspace_repo` y `runs.saved_commit` son de escritura única)
            · Timeout|Cancelled|Spawn|DriverPanic|NotLoggedIn|UsageLimit|RateLimited → InfraFailure
            · OutOfMemory|Api|Execution|CorruptOutput|MissingResult → Failed
            · contexto que no compila (E10-S1) → ContextError: job failed, issue blocked (context_error), sin reintento
            · credencial del rol denegada por el broker (E3-S2) → CredentialDenied: job failed, issue blocked (credential_denied), sin reintento
            · `AK-STATUS: blocked` (o `needs_context` sin allow_needs_human; E7-S7, ADR-0053) → Failed sin verificadores: veredicto
              `agent_blocked` con record_verification (cuenta intento y breaker), driver_outcome agent_blocked, run.agent_blocked
verificador: corrida fallida → falla · comando (issue > rol): sh -c en el cwd, exit 0 = pass · sin comando: solo Completed pasa
```

Pausa por cuota (`Pause{SubscriptionQuota}`): fila en `role_pauses` hasta `resets_at` (o 1 h si el proveedor no lo informa); vale para todos los workers y sobrevive a reinicios (ADR-0022). El checkout excluye en SQL roles pausados y presupuestos agotados.

Heartbeat `Lost` aborta la corrida y no cierra el job. El comando del issue viaja en `payload.verify_cmd` del evento de origen `issue.requested`. Salvaguardas: `AK_CLAUDE_BIN` obligatorio y absoluto, y `AK_MAX_RUNS_PER_DAY` (por defecto 5, máximo 1000; contado bajo advisory lock en la transacción del checkout; evento `worker.daily_cap_reached`). El `verify_cmd` solo se acepta de eventos internos. Las pasadas del scheduler dentro del worker son provisionales hasta que `ak-server` tenga su loop.

### 8.7 API HTTP v1 (E9-S1, ADR-0021)

Contrato completo en `docs/openapi.json` (generado por utoipa desde `crates/api`; un test falla si difiere). DTOs propios, separados de `ak-domain`.

```text
auth:      Authorization: Bearer ak_<prefix 16 hex>_<secreto 64 hex>  → api_keys (prefix, sha256)
orden:     key ausente/inválida/revocada → 401 (también en rutas inexistentes de /v1)
           → scope faltante → 403 → id mal formado/paginación → 400 → cuerpo → 422
           → recurso inexistente u otro tenant → 404 → estado → 409
scopes:    read ⊂ operate, read ⊂ approve; operate ⊄ approve y approve ⊄ operate
GET  /v1/issues[?state&role&objective_id&limit&cursor]   GET /v1/issues/{id}          (read)
POST /v1/issues                             POST /v1/issues/{id}/reopen  (operate; human = owner, + key_id/key_prefix)
GET  /v1/runs[?issue_id]  /v1/runs/{id}  /v1/ledger[?run_id]  /v1/events[?kind]  /v1/events/{id}
GET  /v1/stats[?period=day|month|all]       (read; akctl status y stats)
GET  /v1/roles  /v1/roles/{name}            (AK_ROLES_DIR; vacío sin la variable)
GET  /v1/whoami                             (cualquier key: prefijo, dueño y scopes; H21-D6)
GET  /v1/approvals[?state]  /v1/approvals/{id}                                  (read)
POST /v1/approvals/{id}/approve|reject      (approve, verificado en la base con el secreto de la
                                            key; sin él → 403 auditado; hash distinto, vencida o
                                            decidida → 409; confirmación tipeada distinta → 422)
GET  /v1/objectives[?status]  /v1/objectives/{id}  /v1/key_results/{id}          (read)
POST /v1/objectives  /v1/objectives/{id}/key_results  /v1/objectives/{id}/close (operate;
                                            conexión de operador; 503 sin ella; ADR-0026)
GET|PUT /v1/issues/{id}/threads/{slack|teams}  (read | operate; allowlist del tenant, 422 fuera; ADR-0027)
GET  /openapi.json                          (sin auth)
página:    { items, next_cursor|null }; limit 1..200 (50); keyset (momento, id) desc, events por seq
```

Auth: `Bearer` sin distinguir mayúsculas; dos headers `Authorization` → 401; `/v1/` con barra final pasa por la auth. Las keys las crea y revoca solo el rol administrativo `agentkernel_admin` (`akctl key`, ADR-0024); `akctl` opera todo lo demás por esta API con una key.

Control humano (E7-S4, ADR-0060; `operate`, por la conexión de operador): `POST /v1/roles/{name}/pause|resume|breaker/reset`, `POST /v1/issues/{id}/pause|resume|breaker/reset`. Además `GET /v1/budgets` (`read`), `GET /v1/threads/{canal}?conversation=&thread=` (`read`, búsqueda inversa) y `POST /v1/issues/{id}/comments` (`operate`, `comment.human`).
### 8.8 Bus interno y router (E1-S5, E2-S1, E2-S2; ADR-0020)

```text
append_event ─(misma tx)→ outbox ─ relay publish_outbox(n): NOTIFY ak_events {event_id, seq} + published_at (una tx)
consumidor: catch_up (al arrancar, al reconectar, periódico) + avisos → deliver(event_id):
            tx { advisory lock (consumer, event_id) → ¿consumido? → handle → consume_event(outcome) } ; ya consumido = no actúa
router (consumidor "router"): Router::route(evento) → decisión pura → aplicar en la tx del reclamo
  create_issue (huella activa → se suma) · update_issue (huella —propia en `issues.fingerprint` o adicional en `issue_fingerprints`— o id del issue → issue activo; sin destino → rules.unmatched; un issue activo por (tenant, huella) contando ambas fuentes)
  annotate · ignore (exclusión explícita) · direct_action (solo se registra; ejecutor en fase 3)
  sin regla → rules.unmatched · subject.self_actor (solo github/gitlab/internal) → siempre annotate (no toca contadores ni jobs)
issue_events: create/update sin job = pendiente; ventana por rol y clase (urgent = 0)
scheduler: job cubre lo pendiente, not_before = received_at + ventana del primero (ya si hay urgente)
           issue leased con pendientes → job queued en espera · al arrendar, el job cubre todo lo asociado
           lease vencido con job en espera → Supersede (el que vuelve a la cola lo absorbe)
checkout (E2-S4, ADR-0031): listo (not_before) ∧ rol del worker ∧ job_dispatchable(j, ahora) ∧ cupo de rol y tenant
           job_dispatchable = ¬pausa ∧ ¬presupuesto agotado ∧ ¬role_held ∧ ¬quota_probe_busy ∧ job_batch_released
           ORDER BY severidad×1000 + mención×500 + objetivo(0..100) + aging/min DESC (todo en SQL)
consume_event → bus.consumed (auditoría, sin outbox)
reconciliador (ak-server): muestra de consumos del router → Router::route en seco → distinto → router.decision_mismatch + métrica
```

Tabla de reglas: TOML compilado al arrancar (una regla inválida impide arrancar), en `AK_ROUTING_FILE`. Por defecto es la de producción, `policies/routing.toml` (invariante 7, aprobada en D4 el 2026-10-16); los tests usan la copia `crates/rules/fixtures/routing.toml` y el test de cobertura de kinds corre sobre las dos. Corre en `ak-server serve` (LISTEN) y, provisional, en cada vuelta del worker. `akctl issue create` y `POST /v1/issues` crean el issue directamente (`issues::request`); el router reconoce el `issue.requested` que ya creó su issue (`created_from_event`) y no lo duplica.
### 8.9 Objetivos y key results (E8-S3, ADR-0026)
definir:   humano (operador) → create_objective / add_key_result / close_objective
medir:     ObjectiveTracker (ak-scheduler) tras cada corrida de un issue vinculado y cada hora
           fuentes: verifier (issues_done, issues_done_pct) | prometheus (/api/v1/query)
                    | forge (error claro hasta E1-S2 + E3)
decidir:   ak-domain: met = comparator(current, target); progreso = algún KR se acercó
           (la primera medición es línea de base); corridas sin progreso ≥ K o días ≥ T
           → objective.stalled (una vez, con notification); todos met → done + objective.done
eventos:   key_result.changed (cada cambio de valor), objective.stalled, objective.done;
           correlation_id = id del objetivo; no se asocian a issues (no crean corridas)
planificar (E8-S4, ADR-0054; solo con AK_PLANNING_ROLE):
           consumidor planner: objective.created (una vez) | objective.stalled |
           key_result.added | key_result.changed en regresión | objective.exhausted (tracker)
           → decide_planning (intervalo mínimo, planes por objetivo, una activa)
           → issue del rol planner (huella plan:<objetivo>, max_attempts 2) + planning.scheduled
           corrida → RunResult::final_text → parse_plan (check `plan` del veredicto)
           → record_planning: issues (≤ cupo, profundidad 1) + issue.planned + planning.completed
             en la misma tx que cierra la planificación | 2 fallos → planning.failed
           dependencias: issue.done de la última → planning.issue_ready

### 8.10 Canal Slack (E7-S1, E7-S3, ADR-0027)

```text
proceso:   ak-slack, cliente de /v1 con key read+operate; sin base, sin LLM, sin puerto de escucha
entrada:   apps.connections.open (xapp-) → wss → frame con envelope_id → ack inmediato
           → dedupe (envelope_id, event_id) → mpsc → interacciones
           disconnect / cierre tras hello → reconexión inmediata; error → backoff 1 s·2ⁿ (tope 60 s)
identidad: (team_id, user_id) → humano en policies/approvers.toml + key_env con su key `approve`
           PERSONAL; el adaptador decide con esa key (la base prueba el secreto, humano = owner).
           Fuera de la lista o sin key → efímero "no autorizado"; el intento va con la key del
           adaptador y la base lo audita (approval.decision_denied). E7-S2, ADR-0047
tarjeta:   approval.requested → Block Kit determinista (acción, entorno, motivo, recurso, plan,
           rollback, vencimiento) + Aprobar | Rechazar | Pedir cambios (value = approval_id; el
           hash se lee de la API). Destrucción → modal con el recurso a tipear (la base compara).
           Decidida → chat.update al estado final; approval.* final edita la tarjeta conocida
salida:    GET /v1/events?cursor=<seq> cada AK_SLACK_POLL_MS (hasta el bus, E1-S5)
           issue con hilo → al hilo │ incident.*|approval.*|breaker.* → al canal (abre hilo)
           resto → digest, un mensaje por ventana AK_SLACK_DIGEST_SECS
hilos:     channel_threads (tenant, issue, canal) → (conversation, thread); inmutable; alta solo por
           bind_channel_thread: conversación en channel_allowlist (rol admin) + channel.thread_bound
mensajes:  titular mrkdwn de tabla fija + datos en plain_text saneados; parse none, sin link_names
           ni unfurls; tiempo real de un issue con hilo → al hilo con reply_broadcast
```

### 8.12 Hooks salientes (E12-S4, ADR-0032)

```text
akctl hooks add (rol administrativo) → hook_subscriptions (+ hook_subscription.created)
consumidor del bus "hooks.outbound": evento issue|run|approval|objective.* → hook_deliveries por suscripción que coincide
                                     (misma tx del reclamo; UNIQUE (subscription_id, event_id))
despachador (ak-server): por suscripción con secreto, la cabeza (menor seq pendiente) si venció su backoff y no está arrendada
  → guarda SSRF (resolver, toda IP pública o en AK_HOOKS_ALLOW_CIDRS, conexión fijada a esas IPs) → POST sin redirects, timeout, respuesta acotada
  2xx → delivered · otro / sin respuesta → attempts+1, next_attempt_at = now + base·2^(n-1) (tope) · n = max (10) o falla permanente → dead (DLQ)
DLQ: GET /v1/hooks/dead-letters (read) · akctl hooks dlq
```

Cuerpo: `{event_id, seq, tenant_id, kind, source, occurred_at, correlation_id, subject, payload}` con claves y valores con forma de secreto redactados. Headers: `X-AK-Signature: sha256=<hex>` = HMAC-SHA256(secreto, `<X-AK-Timestamp>.<cuerpo>`), `X-AK-Timestamp` (unix), `X-AK-Event-Id`, `X-AK-Delivery-Id`, `X-AK-Event-Kind`. Entrega al menos una vez: el receptor deduplica por `X-AK-Event-Id` y rechaza timestamps viejos. Ni la URL, ni el cuerpo, ni el secreto, ni la firma van a logs.
### 8.11 Presupuestos y circuit breaker (E5-S2, E5-S3, ADR-0022)
schedule_actionable: enforce_budgets
    1. budget_level(b, now) ≠ ok → budget.soft_threshold / budget.exhausted (una vez por período: dedupe_key con el inicio)
    2. issues queued con issue_exhausted_budget(i, now) → paused (budget_hard)
    3. paused budget_hard sin presupuesto agotado → resume_budget_paused_issue → queued
  → por issue accionable: presupuesto agotado → paused (budget_hard), sin job y sin consumir el motivo
checkout: … AND NOT role_is_paused(tenant, role, now) AND issue_exhausted_budget(issue, now) IS NULL
finish / verificación / reap (misma transacción):
    progreso de la corrida = estado del issue al cerrar el ciclo ≠ estado al arrancar
    issue queued: últimas N corridas (desde el último reset) sin progreso → paused (no_progress)
                  últimas N fallidas → paused (consecutive_failures)
    rol: weighted(corrida) > factor × p95(últimas 50 del rol) → role_pauses (token_spike)
         últimas N del rol fallidas → role_pauses (consecutive_failures)
    → breaker.tripped + breaker_trips_total (los presupuestos agotados, a budget_exhausted_total)
reset humano (rol agentkernel_operator): reset_issue_breaker / reset_role_breaker → breaker.reset con el actor
Más restrictivo gana: basta un presupuesto agotado (tenant, objetivo o rol) para no despachar. Umbrales del breaker en `[breaker]` de `roles/*.toml` (`0` desactiva). `akctl budget [--json]` muestra consumo y remanente; `akctl budget set` exige `AK_OPERATOR_DATABASE_URL`; `akctl breaker reset (--issue|--role) --actor` (también con `AK_OPERATOR_DATABASE_URL`: la app no puede resetear).

### 8.13 Chequeo de retiro de modelos (E5-S5, ADR-0036 §3)
- Tarea de `ak-server` sin LLM (`crates/ak-server/src/retirement.rs`); la lógica pura (parseo de la fuente y cruce) vive en `ak_ledger::retirement`.
- Fuente: `[model-deprecations]` de `infra/versions.toml` (`url` https o `file://`, `format = "anthropic-model-status-md-v1"`: tabla "Model status" de `model-deprecations.md`). Modelos en uso: claves de `AK_PRICES_FILE` y perfiles de `AK_ROLES_DIR`; un alias cubre su id con fecha (`claude-haiku-4-5` ↔ `claude-haiku-4-5-20251001`).
- Corre si el último `model.retirement_checked` tiene más de `AK_RETIREMENT_INTERVAL_SECS` (604800); mira cada `AK_RETIREMENT_TICK_SECS` (3600), lo que cubre la ventana perdida. `AK_RETIREMENT_CHECK=off` la apaga. https sin redirecciones, tope de 2 MiB por `Content-Length` y en streaming; `file://` solo con `AK_RETIREMENT_ALLOW_FILE=true`.
- Eventos (internos, tenant interno, regla `ignore` en el router; los ve el canal): `model.retirement_scheduled` (dedupe `modelo:fecha:notify`; `notify = realtime` con ≤ 30 días, `digest` si falta más; solo modelos no activos o a ≤ 30 días), `model.retirement_check_failed` (dedupe por episodio = seq del último `checked`; motivos `not_configured`, `source_unavailable`, `unknown_format`, `config`) y `model.retirement_checked` (solo si se leyó la fuente).
- Slack trata `payload.notify = "realtime"` como tiempo real solo en eventos `internal` de `model.*`. Nunca escribe en `policies/` ni `roles/`.

### 8.14 Modelo del mundo (E12-S5, ADR-0067)
- Proyección del log (CQRS read model) en `world_nodes` / `world_edges`, escrita solo por el consumidor `worldmodel` (`ak_worldmodel::WorldConsumer`, en `ak-server serve`). Nodos `service`, `repo`, `env`, `deploy`, `incident`, `decision`, `procedure`; aristas `of`, `in`, `runs_in`, `affects`, `deploys_to`, `depends_on`, `built_from`, `about`, `applies_to` (`ak_domain::world::Rel::allows`).
- Procedencia en cada fila: `event_id`, `seq`, `occurred_at` y `via` (kind del evento; `world.asserted` = lo afirmó un agente). Nodo = último escritor por `seq`; arista = primera evidencia. Sin texto libre de terceros: solo claves validadas y valores de un conjunto cerrado.
- Fuentes v1: `deploy.*` (internal), `alert.*` (alertmanager/grafana), `push`/`pr.closed` merged y `deployment_status.success|failure|error` (github), `world.asserted` (internal). Otro `source` con el mismo kind se salta.
- Reconstrucción: `ak_worldmodel::rebuild` / `ak-server world-rebuild`; `ak_worldmodel::digest` es igual al de la incremental.
- `world.assert`: líneas `AK-WORLD-ASSERT: <json>` del texto final, validadas por el worker (≤ 5 por corrida) → `world.asserted` o `world.assert_rejected` (solo motivo). Solo roles con `[context] world = true`.
- `world.query`: extracto en L2 (`dato:mundo`, ≤ 2400 caracteres, `ev:<id>` por línea) para roles con el flag; API `GET /v1/world/neighborhood`, `/v1/world/services/{name}/last-healthy-deploy`, `/v1/world/services/{name}/incidents`; `akctl world node|last-healthy|incidents`.
- Topes: 200 deploys y 200 incidentes por servicio, 1000 decisiones y 500 procedimientos por tenant, 2000 nodos de identidad por tipo (los últimos 500, solo para lo observado: un hecho afirmado no los ocupa); retención de 30 días solo como filtro del extracto.

## 9. Políticas de tokens

### 9.1 Capas del prompt

| Capa | Contenido | Cache | Varía por |
|---|---|---|---|
| L0 | Charter del rol, tools mínimas, metadatos de skills (nombre y descripción) | 1 h compartida | rol |
| L1 | Brief del proyecto (sustituye a CLAUDE.md) | 1 h | proyecto |
| L2 | Tarea, handoff, subgrafo de código con presupuesto, paquete de incidente | sin cache | wake |
| Bajo demanda | Cuerpos de skills, memoria, archivos, tools diferidas | — | — |

Implementación (E10-S1, ADR-0025): `crates/context` (`ak-context`) arma texto y hashes y nunca llama a un modelo (`lint-arch` lo revisa como `PROMPT_ONLY`).

```text
proveedores (en orden de render; prioridad entre paréntesis, más alta = se conserva primero)
  L0  RoleIdentity: identity(255) rules(240) · RoleTools: tools(230) · RoleSkills: skills(220, obligatoria, índice ≤ 1k tokens) skill:<n>(210, cercada, solo preload_skills) · RoleCharter: charter(200, recortable)
      entrada: solo RoleContext (name, tools, [context].charter, [context.budgets], [context].skills/preload_skills)
  L1  ProjectIdentity: project(200) · ProjectBrief: brief(100, recortable)
  L2  SkillsDirectory: skills_dir(250, obligatoria si hay skills bajo demanda; E10-S2, ADR-0065) · IssueTask: task(255, obligatoria, cercada) attempt(210) rejected_project_fields(180, cercada) · PreviousHandoff: handoff(150, cercada)
      · MemoryPointer: memory(110, cercada `dato:memoria`, ≤ 300 tokens; solo con [context] memory = true, E10-S5)
      · CoveredEvents: events_header(101, solo si entra algún evento) event:<seq>(100, cercados, empate por seq desc)
datos de terceros: L1 solo con campos [A-Za-z0-9._/:-]{1,128} (el resto va a L2); L2 entre ~~~~ dato:<tipo> y ~~~~ fin:<tipo> (cerca fija; ~~~ del contenido escapado),
      controles y bidi escapados; L0 dice que esos bloques son datos, no instrucciones
obligatorias (identity, rules, task) que no entran → BudgetTooSmall; el worker lo comprueba al cargar el rol (check_role);
      un ContextError en una corrida → JobOutcome::ContextError: job failed, issue blocked (context_error), sin reintento
golden de L0: crates/context/tests/golden (just context-golden); lint-arch prohíbe reloj, pid, host y env en crates/context/src
presupuesto por capa ([context.budgets], por defecto l0 4000 · l1 11000 · l2 24000; l0+l1 ≤ 15000)
  por prioridad: entra entera → si es recortable, se corta al resto (+ marca) → si no, se omite; todo queda en el reporte
tokens: HeuristicEstimator = ceil(bytes ASCII / 3) + caracteres no ASCII (determinista, subaditivo; margen en ADR-0025)
L0: pin_l0 al cargar el rol → l0_hash = sha256(bytes de L0); cada compilación se verifica contra ese hash (L0Drift si difiere)
render: NoBreakpoints (plano) | PrefixBreakpoints(ttl) (marca al final de L0 y L1); mismo texto y orden
worker: runs.l0_hash (escritura única) · spool input/l0_l1.txt = L0 + "\n\n" + L1 · L2 por stdin (copia l2.txt) · context.json (ids y tokens)
```

L1 sale del `subject` del evento de origen (sin briefs todavía) y L2 de título y cuerpo del issue, el intento y los eventos que cubre el job según el router (`issue_events::for_job`, acción `update`, con su `summary`), como máximo los 50 más recientes, cada uno en su bloque cercado. La tarea de la corrida (stdin) es L2: ya no hay `task_text`.

Memoria del rol (E10-S5, ADR-0037, ADR-0068): `memory_entries` por `(tenant, rol, proyecto)` con procedencia (`agent`, `platform`, `agent+human`), vencimiento que fija la base (14 días `progress`/`handoff`, 90 el resto) y `tsvector`. La escribe el worker sin LLM desde el último checkpoint, `AK-STATUS` con motivo, el handoff, el veredicto en rojo (checks y motivo, sin evidencia), la pregunta humana con su respuesta y hasta 5 notas de `<cwd>/memory/outbox/`; el escáner de `ak_domain::memory` y los valores secretos del entorno rechazan una entrada entera (`memory.rejected`, sin contenido). Se lee en tres capas: puntero en L2, índice y detalle en la instantánea de solo lectura `input/memory/` (`/ak/memory` en docker), borrada al terminar. Es memoria del agente; los hechos del entorno son del modelo del mundo (ADR-0067). Purga humana por `POST /v1/memory/purge` (`purge_memory_with_key`, evento reservado `memory.purged`).

### 9.2 TTL y agrupación

- La unidad es el rol. Cualquier wake renueva el prefijo compartido.
- Si la separación media entre wakes del rol es menor a 60 minutos, TTL de 1 hora; si no, 5 minutos.
- Trabajo no urgente espera en ventana para salir en ráfaga con el rol caliente. Incidentes y menciones humanas pasan directo.
- Resume solo si el agente vuelve a la misma tarea dentro del TTL; si no, sesión nueva con handoff. Implementado en E4-S4 (ADR-0051): `ak_domain::decide_session` (puro) con la corrida anterior del issue, TTL efectivo = mín(TTL del rol, TTL que escribió la sesión), tope de contexto (`AK_RESUME_MAX_CONTEXT_TOKENS`, 60000) y motivo del wake; el resume reusa `cwd` y `.home` de la sesión (solo en modo host) y la decisión queda en `runs.wake_mode`/`wake_reason`.
- Herramientas largas (tests, `terraform apply`) corren en background; la corrida termina y un evento la despierta.
- Sin pings para mantener el cache tibio.

### 9.3 Router de modelos

| Trabajo | Modelo |
|---|---|
| Triage, resúmenes, handoff, relleno de parámetros de procedimientos | pequeño |
| Desarrollo y operación | medio |
| Escalación tras N fallos, riesgo alto o planificación de objetivo | grande |

Failover solo entre wakes: el cache no viaja entre proveedores.

Implementación (E11-S2, ADR-0072): apagado salvo `AK_MODEL_ROUTING_FILE` (borrador en `policies/routing_models.toml.example`), y solo para los roles listados en `[roles.<rol>]`. El router elige uno de los perfiles del rol (nunca el de failover a la API), no un modelo suelto: cada tier resuelve a un perfil por su modelo o por override. Precedencia: failover de cuota → plan de reintento del proveedor → router → primer perfil. Decisión pura `ak_domain::model_routing::decide`: tier del tipo de trabajo (evento de origen → `task` del rol → `development`), piso por riesgo, `large` tras N fallos seguidos del issue (verificación sin progreso; proveedor, cuota e infraestructura no cuentan), un tier más con historial de éxito bajo del perfil, un tier menos mientras el presupuesto restante no cubra la estimación (`role_failover_estimate`) sin bajar del piso de riesgo, y nunca un perfil con modelo retirado (el `model.retirement_scheduled` interno más nuevo del modelo, con fecha firme y `retires_on` ≤ hoy; "not sooner than" no retira) o sin precio: busca arriba y después abajo hasta el piso; sin ninguno, la corrida no se lanza y el issue queda `blocked`/`model_unavailable`. Queda en `runs.profile = {name, model, reason, router: {task, tier, base_tier, failures, table}}`. Tabla inválida, tier sin precio o rol que no resuelve sus tres tiers: el worker no arranca.

### 9.4 Herramientas externas

- RTK en el sandbox, con hook PreToolUse y filtros propios (Terraform). Implementado (E3-S3, ADR-0029): el hook va por el `--settings` explícito de cada corrida desde `/ak` (solo lectura), con una guarda que rechaza `HOME=`, `XDG_*`, `RTK_*` y `env -i` en el comando y falla cerrado sin RTK; un epílogo del contenedor emite `rtk gain` al terminar (línea `ak_rtk_gain` del stream) y el worker lo asienta en `ledger_entries.rtk_bytes_saved` y en `rtk_bytes_saved_total`. Solo en `AK_SANDBOX=docker`. La seguridad R3 no depende de RTK.
- Graphify como CLI, solo para roles que navegan código, con presupuesto por consulta.
- Limceron como destino de cristalización; `ask()` apunta al gateway.

## 10. Seguridad y autonomía

### 10.1 Clases de riesgo

| Clase | Definición | Ejemplos | Control |
|---|---|---|---|
| R0 | Lectura | get/list/describe, `terraform plan`, `kubectl get/logs`, SELECT | ninguno |
| R1 | Cambio reversible o versionado en no-prod | commit, PR, deploy a dev/staging, config en git | verificadores |
| R2 | Cambio en prod con rollback automatizado | rollout, scale, feature flag, merge a main, `terraform apply` sin destruir estado | verificadores + canary + breaker |
| R3 | Irreversible | borrar datos (tablas, buckets, volúmenes, snapshots, PVC), `terraform destroy` de recursos con estado, `git push --force`, borrar ramas o tags remotos, IAM (usuarios, roles, políticas, RBAC cluster-wide), secretos (crear, rotar, leer en claro, KMS) | aprobación humana atada al hash |

Desconocido → R2, nunca R0. La lista vive en `policies/risk.toml` y los casos en tests table-driven.

Implementación (E6-S1, `ak-policy`, puro): `Classifier::classify_command` parte el comando de shell en comandos simples (comillas, `&&`/`||`/`;`/`|`, `$(...)`, envoltorios como `sudo`, `env`, `bash -c`) y aplica una regla por programa (git, kubectl, aws, gcloud, gsutil, az, terraform, helm, docker, clientes SQL, redis, curl); la clase de un compuesto es la más severa. `classify_terraform_plan` mira `resource_changes[].change.actions`: borrar o reemplazar un tipo de `stateful_resources` es R3 `data_destruction`; tocar prefijos de IAM o secretos es R3; el resto de los cambios, R2; solo `no-op`/`read`, R0. El resultado lleva `unknown = true` si alguna parte no la reconoció ninguna regla: el PEP registra `risk.unknown`. Ante la duda, hacia arriba: código en línea, scripts y ejecutores (`npx`, `make`) son R2 como mínimo y R3 si contienen un patrón R3; `rm`/`find -delete` fuera del cwd son R3 si son recursivos (ADR-0022, correcciones de QA). Motivos: `read_only`, `reversible`, `prod_change`, `iam`, `secrets`, `data_destruction`, `unknown`. `policies/risk.toml` y `policies/risk_cases.toml` son borradores pendientes de revisión humana.

### 10.2 PDP y PEP

- PDP: `cedar-policy` evalúa (principal=rol, action, resource=recurso+entorno, context=riesgo, approval_id).
- PEP en el loop propio: interceptor de tool calls antes de ejecutar, en el host, con el mismo `decide_hook` y el mismo log que el hook de la CLI (ADR-0069).
- PEP en Claude Code CLI: hook PreToolUse que llama a `akctl policy check` (local, determinista) y bloquea con mensaje.
- Las políticas se versionan en `policies/*.cedar` con fixtures de autorización en CI.

Implementación (E6-S2, ADR-0038, `ak_policy::PolicyEngine`): `principal = AgentKernel::Role`, `action = Action::"execute"`, `resource = Resource::"<env>/<tool>"` (atributos `tool`, `env: Env`), `context = {risk 0..3, reason, tenant, approval_id?}`; schema en `policies/agentkernel.cedarschema`, validación estricta al cargar (inválida → `ak-server` no arranca). Veredictos `allow` (con obligaciones `@verifiers`), `deny` (motivo `@reason`, `no_permit` o `policy_error`: un error de evaluación nunca es allow) y `approval_required` (forbid con `@reason("approval_required")`). Fixtures en `policies/tests/*.toml`. `policy_versions` (git_sha, digest, policies, loaded_at; append-only) se escribe al arrancar; `policy.decided` va al log por `ak_store::policies::record_decision`. `akctl policy check` sale 0/4/8 (allow/deny/approval_required). El PEP del sandbox solo pasa `approval_id` cuando el hash de la llamada es el de una aprobación vigente del issue, que el worker escribe en `/ak/pep.json` (E6-S3, ADR-0047).

### 10.3 Broker de credenciales

- GitHub App: tokens de instalación (1 h) con permisos por repo.
- AWS: `AssumeRole` con session policy por corrida, 15–60 min.
- Kubernetes: `TokenRequest` sobre una ServiceAccount por rol con RBAC mínimo.
- Credenciales R3 solo se emiten con `approval_id` aprobado y vigente (`credential_approval_is_valid`: aprobada, mismo tenant e issue que la corrida que pide, corrida posterior a la decisión, dentro de `use_by`; ADR-0047).
- Se inyectan como archivos o variables en el sandbox; la salida se redacta.

Implementación (E3-S2, ADR-0048): el rol declara `credentials = [...]`; el worker las pide al broker después de `start_run` y las pasa en `RunRequest::credentials` (separado de `env`: entran al proceso después del filtro del proveedor y nunca llegan al verificador). En docker van como `-e NOMBRE` con el valor solo en el entorno del cliente. `RunRequest::redactor()` (= `env` ∪ credenciales) redacta traza, stderr, resultado y pánico; el worker repasa la traza con el mismo redactor antes de subirla. Una denegada → la corrida no se lanza y el issue queda `blocked` con `credential_denied`. Al terminar el proceso, `Broker::revoke_run`; el trigger de `runs.ended_at` es la red. `env_var` del catálogo con lista negra en la base y en Rust (`credential_env_var_allowed` = `ak_broker::env_var_allowed`); tope de 16 emisiones por corrida (SQLSTATE 54000, `run_cap_exceeded`); cambiar o quitar una entrada del catálogo revoca lo vigente (`catalog_changed`). La renovación en caliente (criterio 2 del backlog) queda diferida.

### 10.4 Sandbox

Un contenedor por corrida desde la imagen base (`infra/sandbox/`), con límites de CPU, memoria y pids, egress por allowlist y timeout. Un reconciliador limpia contenedores huérfanos.

Implementación (E3-S1, ADR-0019): `AK_SANDBOX=docker` usa `ak_supervisor::DockerLauncher` (CLI `docker`): `ak-run-<run_id>` como `agent`, `--cap-drop ALL`, `no-new-privileges`, `--cpus`/`--memory` sin swap/`--pids-limit`, `--log-driver none`, solo `/workspace` (cwd) y `/ak` (prompt, solo lectura) montados; el spool y el `HOME` del worker quedan fuera. Red: `--network none` o una red `--internal` cuya única salida es el proxy propio `ak-egress-proxy` con lista blanca exacta (`infra/egress/`, `just sandbox-net`, ADR-0076 §5); por ADR-0076 §4 solo la corrida del agente (y la excepción explícita de `canary` mediante `SandboxExec::with_network`) recibe esa red y las variables de proxy, mientras que los verificadores (`ak-verify-*`), herramientas largas (`ak-tool-*`) y sondas de arranque corren siempre con `--network none` y sin variables de proxy. Secretos por `-e NOMBRE` (sin valor en argv; visibles en `docker inspect` mientras vive el contenedor). Pendientes de producción en ADR-0019.

## 11. Layout del repositorio

```text
.
├── CLAUDE.md
├── LEARNINGS.md
├── Cargo.toml                # workspace
├── justfile
├── crates/
│   ├── domain/ store/ ingress/ rules/ scheduler/ policy/ broker/ ledger/
│   ├── worldmodel/ api/ cli/ channels-slack/ channels-telegram/ supervisor/ drivers/ context/   # cli: binario akctl
│   ├── verifiers/ evals/ procedures/ gateway/ wasm-host/
│   ├── telemetry/            # logs JSON, OTLP, correlation_id, /metrics (ADR-0017)
│   ├── hooks/                # hooks salientes: consumidor, despachador, firma, guarda SSRF (ADR-0032)
│   ├── ak-server/            # binario: api + ingress + rules + hooks + scheduler + policy
│   └── ak-worker/            # binario: supervisor + drivers + context + verifiers
├── python/
│   └── teams-adapter/
├── ui/                       # fase 3
├── policies/                 # *.cedar, risk.toml, fixtures
├── roles/                    # charter y configuración por rol
├── infra/
│   ├── docker-compose.yml
│   ├── sandbox/Dockerfile    # claude CLI, rtk, gh, git, kubectl, terraform (versiones fijas)
│   └── versions.toml
├── migrations/
├── evals/                    # set de issues y fixtures
└── docs/
    ├── ARCHITECTURE.md  BACKLOG.md  ROADMAP.md
    ├── adr/  reference/  evals/
```

## 12. Observabilidad

- `tracing` + OpenTelemetry con `correlation_id` de punta a punta: evento → job → run → asientos → aprobación. Todo vive en `ak-telemetry` (ADR-0017): logs JSON a stdout, OTLP/HTTP solo si `OTEL_EXPORTER_OTLP_ENDPOINT` está definido, header `x-correlation-id` (se acepta o se genera un UUIDv7 y se devuelve). Cada span de etapa (`ingress`, `rules`, `scheduler`, …) lleva el campo `correlation_id`.
- Los secretos se registran solo envueltos en `ak_telemetry::Secret`, que imprime `[REDACTED]` en logs y atributos de trazas (invariante 5).
- Métricas Prometheus en `GET /metrics` de `ak-server`, registradas desde el arranque: `weighted_tokens_per_delivered_issue`, `cache_hit_ratio{role}`, `wakes_idle_total` (debe ser 0), `rtk_bytes_saved_total`, `approvals_pending_age_seconds`, `crystallization_rate`, `breaker_trips_total` (disparos del breaker de issue o rol), `budget_exhausted_total` (presupuestos agotados, una vez por período), `runs_without_progress{role}` (corridas cuyo ciclo, verificación incluida, deja el issue en su estado de arranque), `pending_events_reentries_total`, `jobs_queued{role}` y `jobs_leased{role}` (cola por rol, E2-S4), `router_reconcile_checked_total` y `router_reconcile_mismatches_total` (debe ser 0; ADR-0031). Las familias con `role` arrancan con la serie `role="none"`.
- Cifras durables de eficiencia (E5-S4, ADR-0056): la función SQL `role_efficiency(tenant, since, until)` da por rol tokens ponderados, prompt y cache leído, entregas, corridas, corridas sin progreso, wakes ociosos (espejo de `Job::has_actionable_reason`) y bytes de RTK. La leen `GET /v1/stats` (`by_role`) y el digest diario `efficiency.daily` (día UTC cerrado, uno por tenant). Las métricas Prometheus del mismo nombre son del proceso; las de la base sobreviven a reinicios.
- Trazas completas en object store con retención y redacción (E3-S5, ADR-0028): puerto `ak_store::objects::ObjectStore` (semántica S3/R2) con `FsObjectStore` en `AK_TRACES_DIR`; clave `traces/<tenant>/<día>/<run_id>.jsonl` en `runs.trace_ref`; el arnés redacta y recorta cada línea antes de escribir el spool (topes por línea y total, marcadores `ak_truncated` con el tamaño original); retención `AK_TRACE_RETENTION_DAYS`; lectura por `GET /v1/runs/{id}/trace` (410 si venció).

## 13. Estrategia de pruebas

| Nivel | Herramienta | Qué cubre |
|---|---|---|
| Unitarias | `cargo test` | máquinas de estado, clasificador de riesgo, fórmula de tokens, parsers |
| Propiedad | `proptest` | scheduler (exactly-once por lease), coalescing, presupuestos |
| Integración | `#[sqlx::test]` sobre el Postgres de `infra/docker-compose.yml` (ADR-0016) | repositorios, outbox, leases concurrentes, RLS |
| Contrato | fixtures grabadas | webhooks de GitHub/GitLab/Alertmanager, stream-json de Claude Code, respuestas de proveedores |
| Políticas | fixtures Cedar en CI | cada regla R0–R3 con casos positivos y negativos |
| Evals | `crates/evals` | tokens ponderados por issue, tasa de éxito, por perfil |
| Soak | entorno dev 24 h | cero wakes ociosos, sin contenedores huérfanos |

## 14. Decisiones

Ver `docs/adr/`. Las que condicionan todo lo anterior: ADR-0001 (lenguajes), ADR-0003 (cero wakes sin trabajo), ADR-0004 (prefijo propio), ADR-0007 (autonomía salvo R3), ADR-0010 (tokens ponderados). ADR-0018 fija el esqueleto vertical (worker integrado, verificador mínimo, `akctl`) y sus partes provisionales. ADR-0025 fija el compilador de contexto por capas (presupuestos, hash de L0, heurística de tokens y render por proveedor). ADR-0031 fija la prioridad efectiva, los bulkheads, el predicado de despacho `job_dispatchable` y el reconciliador del router. ADR-0053 fija cómo se guardan los checkpoints y qué hace cada `AK-STATUS`.
