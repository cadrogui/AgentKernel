# CLAUDE.md — AgentKernel

Control plane para agentes de IA 100% autónomos, con el ahorro de tokens como requisito de diseño. Los agentes reciben objetivos medibles y deben cumplirlos; la plataforma decide cuándo despiertan, con qué contexto, con qué credenciales y cuánto pueden gastar. Nombre de trabajo: AgentKernel (renombrable).

## Stack

- Rust, edición 2024: plano de control y plano de ejecución completos. Workspace Cargo en `crates/`.
- Python 3.12: solo `python/teams-adapter` (Microsoft 365 Agents SDK) y, si se necesita, `python/agent-sdk-harness`. Nada más vive en Python.
- TypeScript estricto: solo `ui/` (fase 3).
- Postgres 16: única base (event log, jobs, ledger, políticas, modelo del mundo).
- Git: repo local (`main`), sin remoto por decisión del usuario (2026-10-05).
- Herramientas externas, versiones fijadas en `infra/versions.toml`: Claude Code CLI (headless), RTK, Graphify, Limceron.

## Invariantes (no se negocian en código ni en PRs)

1. Ningún crate del plano de control (`domain`, `store`, `ingress`, `rules`, `scheduler`, `policy`, `broker`, `ledger`) importa clientes de LLM ni construye prompts. CI lo verifica (E0-S1).
2. Ningún agente despierta sin trabajo accionable. La decisión es SQL. La métrica `wakes_idle_total` debe ser 0.
3. Toda llamada a un modelo pasa por un driver o por el gateway y deja un asiento en el ledger. Sin asiento, no existió.
4. La capa L0 del prompt es idéntica byte a byte para todos los agentes de un rol.
5. Las credenciales son efímeras, las emite el broker y se inyectan en el sandbox. Nunca van en prompts, logs ni trazas.
6. Autonomía total salvo la clase R3 (destrucción de datos, IAM, secretos). R3 exige aprobación humana atada al hash del artefacto y nunca se autoaprueba; el timeout rechaza.
7. Cambios de política (`policies/*.cedar`), promoción de procedimientos y tabla de precios entran por PR revisado por humano.
8. La salida de herramientas pasa por RTK dentro del sandbox. Las salidas largas se recortan en origen, no en el prompt.

## Mapa de documentos

- `docs/ARCHITECTURE.md`: componentes, lenguajes, responsabilidades, patrones y contratos.
- `docs/BACKLOG.md`: doc canónico de epics, historias y criterios de aceptación.
- `docs/ROADMAP.md`: roadmap vivo por sprint.
- `docs/adr/`: decisiones de arquitectura. Toda decisión nueva es un ADR antes de implementar.
- `docs/reference/`: notas sobre Paperclip, Claude Code headless y herramientas externas.
- `docs/evals/`: baseline y resultados de experimentos.
- `docs/status/revision-humana.md`: lista viva de lo que necesita revisión o decisión humana. El coordinador la actualiza en cada merge que agregue un archivo protegido, un borrador o una decisión.
- `LEARNINGS.md`: errores y reglas (ver §2).

Correspondencia con las reglas de abajo: el "doc canónico" es `docs/BACKLOG.md` y el roadmap vivo es `docs/ROADMAP.md`. No hay copias en la raíz: se borraron los duplicados el 2026-10-05.

## Comandos

`just --list` es la fuente de verdad.

- `just db-up` / `just db-down`: Postgres 16 de `infra/docker-compose.yml` en `127.0.0.1:5433` (puerto del host cambiable con `AK_PG_PORT`). `down` conserva el volumen; `docker compose -f infra/docker-compose.yml down -v` lo borra.
- `just dev`: `db-up` + `migrate` y corre `ak-server serve` y, solo si `AK_CLAUDE_BIN` está definido, `ak-worker`, en primer plano; Ctrl-C apaga ambos. `GET /health` responde 200 si la base contesta y 503 si no. El server escucha en `AK_HTTP_ADDR` (por defecto `127.0.0.1:8080`).
- Observabilidad (E0-S4, ADR-0017): `ak-server` y `ak-worker` llaman a `ak_telemetry::init` al arrancar. Logs JSON a stdout (nivel por `RUST_LOG`, por defecto `info`; un `RUST_LOG` inválido aborta). Trazas OTLP/HTTP solo con `OTEL_EXPORTER_OTLP_ENDPOINT` (p. ej. `http://127.0.0.1:4318`); sin la variable no hay exportador, y con un collector caído se loguea `BatchSpanProcessor.ExportError` sin cortar el server. `GET /metrics` en formato Prometheus 0.0.4; toda respuesta HTTP lleva `x-correlation-id`. Un dato sensible se registra solo como `ak_telemetry::Secret`.
- Postgres paralelo (otro agente ya usa 5433): exportar los tres, `COMPOSE_PROJECT_NAME=ak-<historia> AK_PG_PORT=<puerto> DATABASE_URL=postgres://agentkernel:agentkernel@127.0.0.1:<puerto>/agentkernel`, y al final `docker compose -f infra/docker-compose.yml down -v` con el mismo `COMPOSE_PROJECT_NAME`.
- `just demo` (ADR-0018, ADR-0024): `migrate`, key de la demo con el rol administrativo (revocada al salir), `ak-server` en un puerto libre (`AK_DEMO_PORT` lo fija), `akctl issue create` de ejemplo por la API, `ak-worker --until-idle` con el `claude` FALSO y el rol fixture `crates/ak-worker/tests/fixtures/roles/`, y `akctl status`. Nunca toca la CLI real. Deja datos en la base `agentkernel` (cuentan para el tope diario de ese día; `AK_DEMO_MAX_RUNS`, por defecto 20).
- Compilador de contexto (E10-S1, ADR-0025): `crates/context` (`ak-context`) arma L0/L1/L2 y hashes, nunca llama modelos ni depende de `ak-drivers` (`lint-arch` lo revisa en la lista `PROMPT_ONLY`). Un proveedor de L0 implementa `L0Provider` y solo ve `RoleContext`; nada variable entra en L0 (invariante 4). El worker fija L0 por rol al cargar (`pin_l0`), registra `runs.l0_hash` (escritura única, trigger) y falla la corrida si hay `L0Drift`. Presupuestos en `[context.budgets]` del rol (por defecto 4000/11000/24000, `l0+l1 ≤ 15000`); tokens con `HeuristicEstimator` (sin API). Spool: `input/l0_l1.txt`, `l2.txt` (stdin) y `context.json`. Datos de terceros: L1 solo con campos que pasan `is_safe_project_field` (el resto va a L2), L2 entre `~~~~ dato:<tipo>` y `~~~~ fin:<tipo>` (`Section::fenced`: cerca fija, `~~~` del contenido escapado, L-146). Un `ContextError` en una corrida es no reintentable: issue `blocked` con `context_error`. Secciones obligatorias (`identity`, `rules`, `task`): si no entran, `BudgetTooSmall`; el worker usa `check_role` al cargar. Golden de L0 en `crates/context/tests/golden/`, se regenera con `just context-golden` (revisar el diff); `lint-arch` prohíbe reloj, pid, host y `env::var` en `crates/context/src`. Un rol con `[context]` necesita que `ak-drivers` la acepte (campo `_context` en su `RoleFile`).
- `akctl` (E9-S2, ADR-0024, crate `crates/cli`): lecturas y operaciones por la API v1 con una key (`AK_API_URL`, `AK_API_KEY`): `status`, `issues`, `issue create|show|reopen`, `runs`, `stats [--period day|month|all]`, `events replay [--after <seq>]`, `approve|reject <id> --hash`; `--json` en cualquier posición. `key create|revoke` va a la base con el rol administrativo (`AK_ADMIN_DATABASE_URL`). `budget`, `budget set` y `breaker reset` van a la base con el rol de operador (`AK_OPERATOR_DATABASE_URL`, ADR-0022); `pause`/`resume` y `policy check` existen y salen con código 7 nombrando su historia. Códigos: 0 ok, 1 falla, 2 uso/config, 3 401, 4 403, 5 404, 6 409, 7 pendiente. Tests por el binario real contra la API en un puerto efímero: `crates/cli/tests/akctl.rs` (cada subcomando nuevo: camino feliz, de error y código). El `--verify-cmd` viaja en `payload.verify_cmd` del evento `issue.requested`; API (y por ella akctl) crea issues con `ak_store::issues::request`.
- API HTTP v1 (E9-S1, ADR-0021): `crates/api` (`ak-api`, axum + utoipa 5) montada por `ak-server serve` en `/v1`; `GET /openapi.json` sin auth. Auth `Bearer ak_<prefix>_<secreto>`; keys con `akctl key create --owner <humano> --scopes read,operate,approve` (solo stdout: la key, una vez) y `akctl key revoke <prefijo> --by <humano>`, ambos con el rol administrativo. 401 sin key válida (también en `/v1/`, rutas inexistentes y con dos headers `Authorization`; `Bearer` sin distinguir mayúsculas), 403 sin scope, 404 si no existe o es de otro tenant. Reabrir exige `operate`: la app solo reabre con `issues::reopen_with_key(prefix, secreto)` → `reopen_issue_with_key`, que verifica el secreto en la base (tiempo constante) y registra como humano el `owner` de la key, con `key_id`/`key_prefix`; `reopen_issue(issue, human)` es solo del dueño. Toda acción humana nueva que la app registre en nombre de una key (aprobar en E6-S3) prueba el secreto en la base igual (ADR-0024). `akctl key create [--json]` imprime la key en texto plano a propósito (única vez). `GET /v1/stats` alimenta `akctl status|stats`. `GET /v1/roles` lee `AK_ROLES_DIR` (opcional en el server). Contrato versionado en `docs/openapi.json`: tras tocar `crates/api`, `just openapi` (el test `crates/api/tests/openapi.rs` falla si quedó viejo). Test de contrato en `crates/api/tests/http.rs`: cada operación nueva necesita un caso ahí o el test falla.
- Adaptador de Slack (E7-S1/E7-S3, ADR-0027): binario `ak-slack` del crate `crates/channels-slack`, cliente de la API v1 (key `read,operate`, nunca `approve`), sin base ni LLM (está en `lint-arch`). Socket Mode con ack antes de procesar, dedupe por `envelope_id` y backoff; aprobadores en `policies/approvers.toml` por `(team_id, user_id)`; hilos en `channel_threads` vía `GET|PUT /v1/issues/{id}/threads/{canal}`, solo hacia conversaciones de `channel_allowlist` (la escribe el rol administrativo; la app recibe 42501) y con evento `channel.thread_bound`; datos de eventos solo en bloques `plain_text` saneados (nunca en mrkdwn); eventos por poll de `/v1/events` con cursor = `seq` hasta el bus (E1-S5). Tests en `crates/channels-slack/tests/adapter.rs` con un Slack falso local (axum + WebSocket) y la API real sobre `#[sqlx::test]`: nunca Slack real. Variables en el README.
- `ak-worker` (ADR-0018): no arranca sin `AK_CLAUDE_BIN` absoluto (sin default al `PATH`), `AK_ROLES_DIR` y `AK_PRICE_VERSION`; tope `AK_MAX_RUNS_PER_DAY` (5, máx. 1000, cuenta `runs` desde 00:00 UTC bajo advisory lock en el checkout). Lista completa de variables en el README. `--until-idle` termina cuando una vuelta no crea jobs ni corre nada. El worker también corre `reap_expired` y `schedule_actionable` (provisional, hasta el loop del server). El entorno del agente es `PATH` y `AK_AGENT_ENV`; `HOME` es `<run>/.home` (vacío, nunca el del usuario) y el login va por `CLAUDE_CODE_OAUTH_TOKEN`. Spool por corrida fuera del cwd, en `AK_WORKSPACES_DIR/.spool/<run_id>/` (0700: `input/`, `stream.jsonl`, `usage.json`); `Worker::recover` (al arrancar y al principio de cada vuelta, antes del reaper) nunca toca corridas vivas, mata huérfanos (pgid o contenedor de `runs`) confirmando que murieron y asienta el máximo entre `usage.json` y el stream con `LedgerRepository::append_run_once` (idempotente). El spool es local al host (`runs.spool_ref`).
- Decoradores del puerto (E4-S3, ADR-0030, `crates/drivers/src/decorators/`): toda corrida del worker pasa por `ExecutionStack` (medición → telemetría → presupuesto → reintento → redacción → perfil). El worker solo acepta `MeteredRun` (lo produce solo `MeteringDecorator`; `compile_fail` en `metering.rs`). El asiento lo escribe `WorkerLedgerSink` (spool + ledger con reintentos, `Handle::block_on` en el hilo del driver); la recuperación sigue igual. Lo transversal nuevo va en un decorador, no en el arnés ni en el loop del worker. Presupuesto: `BudgetGate` (por defecto `ak_worker::budget::DbBudgetGate` con los `budgets` de la base, ADR-0022; `Unlimited` es el Null Object y `Worker::set_budget_gate` lo reemplaza en tests); el arnés avisa cada turno cerrado por `RunRequest::on_turn` y la guarda corta con `CancelFlag::child()` (nunca la bandera del worker, que significa lease perdido). `Api{overloaded|server_error}` → `RunResult::retry` + handoff → `JobOutcome::ProviderUnavailable` (wake nuevo con `jobs.not_before` por backoff 30 s ×4 con tope de 15 min y jitter; agotado → `blocked`/`provider_unavailable`; `fallback_profile` del rol, distinto del principal, o el mismo perfil). Tras un pánico, la medición mata el sandbox antes de leer `stream.jsonl`. Handoff mínimo en `runs.handoff`, perfil en `runs.profile`. Prueba de mutación: feature `mutation-testing` (solo tests, release no compila), `crates/ak-worker/tests/mutation.rs`; `just test` y `just lint` la incluyen. Escenarios del falso: `budget_turns`, `api_529` (un nombre de escenario de 8+ caracteres que aparezca en la salida se redacta, L-181).
- Sandbox (E3-S1, ADR-0019): `AK_SANDBOX=host|docker` (por defecto `host`). En docker, contenedor `ak-run-<run_id>` por corrida (`ak_supervisor::DockerLauncher`, puerto `ak_drivers::Launcher`), `AK_CLAUDE_BIN` es la ruta dentro de la imagen y los límites van por `AK_SANDBOX_{IMAGE,CPUS,MEMORY,PIDS,NETWORK,PROXY}`. `runs.sandbox_*` guarda qué matar (la recuperación nunca lee un `pgid` del spool) y `runs.driver_outcome` el motivo (`oom`, `timeout`...). `just sandbox-test-image` (imagen `ak-sandbox-test:dev` con el `claude` FALSO en `/opt/fake-claude`), `just demo-docker`, `just test-sandbox` (tests `#[ignore]` con Docker real) y `just sandbox-net up|down` (red interna + proxy `ak-egress:dev` con `infra/egress/allowlist`).
- Ingress (E1-S2..S4, ADR-0023, `crates/ingress`): `ak-server` monta `POST /hooks/github`, `/hooks/generic/{source}`, `/hooks/alertmanager` y `/hooks/grafana`. Secretos en la variable o en `<VAR>_FILE` (nunca las dos): `AK_GITHUB_WEBHOOK_SECRET` (exige `AK_GITHUB_SELF_LOGINS` y/o `AK_GITHUB_SELF_APP_IDS`, o el server no arranca), `AK_HOOK_SECRET_<FUENTE>` (`DEPLOY_BOT` → `deploy-bot`), `AK_ALERTMANAGER_TOKEN` y `AK_GRAFANA_TOKEN` (Bearer). Además `AK_HOOK_SCHEMAS_DIR` (por defecto `policies/hooks`, un `<kind>.schema.json` por kind) y `AK_INGRESS_MAX_BODY_BYTES` (1 MiB). Una fuente sin secreto responde 401, nunca 404. La procedencia va en `subject.self_actor = true` (contrato con el router): solo GitHub lo pone, con la firma verificada y a partir de `sender`/app id, y nunca se copia del payload; hooks y alertas no lo ponen. No cambiar la firma de `append_event`. Los snapshots de GitHub se regeneran con `AK_UPDATE_SNAPSHOTS=1 cargo test -p ak-ingress --test github_normalize` (revisar el diff).
- Presupuestos y breaker (ADR-0022): `akctl budget [--json]` y `akctl budget set ... --actor <humano>` entran con `AK_OPERATOR_DATABASE_URL` (rol `agentkernel_operator`, distinto de `agentkernel_admin`, que solo administra keys; la app solo lee `budgets`); `akctl breaker reset (--issue <id> | --role <rol>) --actor <humano>` (también con `AK_OPERATOR_DATABASE_URL`: los resets son de `agentkernel_operator`, nunca de la app). Salir de `paused` nunca es un UPDATE de la app: `issues::resume_budget_paused` (lo decide el SQL) o `issues::reset_breaker` (humano); pausar es `issues::pause` con motivo. `runs.progressed` es NULL mientras el issue está en `verifying` y lo fija la verificación. Tests que prueban otros topes apagan el breaker con `BreakerConfig::disabled()`. Un asiento en `ledger_entries` lleva el rol y tenant de su corrida (trigger).
- Bus y router (ADR-0020): toda fila de `events` nace con su fila de `outbox` (`append_event`). Consumidores del bus = `impl ak_store::bus::Consumer` (idempotentes por `(nombre, event_id)` en `event_consumptions`; `bus::deliver`/`catch_up`/`run_consumer`); el relay es `bus::publish_all_pending`/`run_relay`. El router (`ak-rules`, consumidor `router`) carga la tabla de `AK_ROUTING_FILE` (de referencia: `crates/rules/fixtures/routing.toml`; la de producción irá a `policies/routing.toml` por PR humano) y corre en `ak-server serve` y, provisional, en cada vuelta del worker. Todo `kind` nuevo que emita el código necesita una regla o un `ignore` en la tabla y una entrada en `crates/rules/fixtures/known_events.json` (test de cobertura). Un evento causado por el propio agente lleva `subject.self_actor = true` (lo escribe ingress tras verificar al emisor) y el router lo anota solo si `source` es `github` o `internal`; `payload.actor` no tiene efecto. Consumir un evento es `bus::deliver` → `consume_event` (la app no inserta en `event_consumptions`). Un issue activo por `(tenant, huella)` (índice único). Un scratchpad lo comparten varios agentes: scripts propios en un subdirectorio con nombre de la rama (L-094).
- Hooks salientes (E12-S4, ADR-0032, crate `crates/hooks`, en `lint-arch`): `akctl hooks add|disable` (rol administrativo; la app solo lee `hook_subscriptions`, L-077) y `akctl hooks dlq` (API, `GET /v1/hooks/dead-letters`). `ak-server serve` corre el consumidor `hooks.outbound` (encola en `hook_deliveries` en la tx del reclamo) y el despachador (cabeza por suscripción = orden; backoff; DLQ al agotar `AK_HOOKS_MAX_ATTEMPTS`). Secreto de firma por suscripción en `AK_OUTHOOK_SECRET_<NOMBRE>[_FILE]` (sin él no se despacha). Guarda SSRF en cada intento: solo IPs públicas salvo `AK_HOOKS_ALLOW_CIDRS`, conexión fijada a las IPs verificadas, sin redirects, `https` salvo `AK_HOOKS_ALLOW_HTTP=true`. Nunca loguear la URL (puede llevar un token) ni el cuerpo: errores de `reqwest` con `without_url()`. Tests con el receptor falso de `crates/hooks/tests/common` (127.0.0.1 en la allowlist); jamás un destino real. `hook_subscription.*` está en `ignore` en la tabla de ruteo de referencia.
- Relación evento ↔ issue: `issue_events` (no los contadores) decide lo pendiente; un issue puede tener un job `leased` y uno `queued` en espera; al arrendar, el job cubre todo lo asociado hasta ese momento (E2-S2).
- Objetivos y key results (E8-S3, ADR-0026): `akctl objective create|kr add|close` (por la API) y `POST /v1/objectives`, `.../{id}/key_results`, `.../{id}/close` (scope `operate`) son acciones humanas: las funciones `create_objective`, `add_key_result` y `close_objective` NO están concedidas a `agentkernel_app` sino a `agentkernel_operator` (rol NOLOGIN creado de forma idempotente); el server las llama por `AK_OPERATOR_DATABASE_URL` (usuario LOGIN miembro de ese rol; sin la variable esos endpoints responden 503). Hoy "humano" = dueño de una key `operate` (candidato a scope propio, ADR-0026). `akctl objective list|show` y `GET /v1/objectives`, `/v1/key_results/{id}` leen como cualquier recurso. Medir es de `ak_scheduler::objectives::ObjectiveTracker` (el worker lo llama tras cada corrida de un issue vinculado y cada `AK_OBJECTIVES_RECOMPUTE_SECS`, en serie dentro del tick); la decisión pura (`met`, progreso, estancamiento, `done`) vive en `ak-domain`. Fuentes: `verifier` (`issues_done`, `issues_done_pct`), `prometheus` (`AK_PROMETHEUS_URL`; sin redirecciones, cuerpo ≤ 1 MiB, timeout 10 s) y `forge` (error claro hasta E1-S2/E3). La base acota `last_progress_at` y `measured_at` a `now()` + 5 s. Eventos `key_result.changed`, `objective.stalled` y `objective.done` con `correlation_id` = id del objetivo; no se asocian a issues (no crean corridas). Tests: el dueño del `#[sqlx::test]` hace de operador; el tracker corre como la app; Prometheus es un axum local (`crates/scheduler/tests/objectives.rs`).
- `just migrate`: `db-up` + `ak-server migrate` (migraciones embebidas con `sqlx::migrate!` desde `migrations/`); imprime cuántas aplicó y es idempotente.
- `just test`: `db-up` + `cargo test --workspace --all-targets`. Los tests de integración son `#[sqlx::test]` (una base por test sobre el Postgres de compose; ADR-0016); `cargo test` sin base levantada los hace fallar.
- Dos URLs de base: `DATABASE_URL` es el dueño (migraciones y el arnés de `#[sqlx::test]`; por defecto `postgres://agentkernel:agentkernel@127.0.0.1:5433/agentkernel`) y `AK_APP_DATABASE_URL` es la aplicación (`ak-server serve`, `ak-worker` y los pools de los tests; por defecto `postgres://agentkernel_app:agentkernel_app@127.0.0.1:5433/agentkernel`). `just db-up` crea o actualiza los usuarios LOGIN `agentkernel_app` y `agentkernel_admin` con `scripts/db-app-user.sh` (contraseñas distintas, de sus URLs); los permisos los dan las migraciones. Ninguna contraseña vive en el código: `AK_APP_DATABASE_URL` es obligatoria también para los tests (la exporta el justfile). La app tiene UPDATE por columna sobre `issues` (nunca de los topes), solo SELECT/INSERT sobre `events` (vía `append_event`) y `ledger_entries`, y solo SELECT sobre `api_keys`. Crear y revocar keys (`create_api_key`/`revoke_api_key`, SECURITY DEFINER, emiten `api_key.created`/`api_key.revoked`) solo lo puede el usuario LOGIN `agentkernel_admin` (`AK_ADMIN_DATABASE_URL`, por defecto `postgres://agentkernel_admin:agentkernel_admin@127.0.0.1:5433/agentkernel`; ADR-0024), que no tiene ningún otro privilegio. El justfile NO la exporta a todas las recetas (solo `db-up`, `test` y la parte de keys de `demo`); `ak-server` y `ak-worker` abortan si la ven en su entorno (`forbid_admin_url_in_env`) y `verify_app_privileges` rechaza una URL de app que pueda crear keys; `akctl key` exige `verify_admin_privileges`. Tests que crean keys usan `ak_store::admin_options_for` (nunca la app, que recibe 42501); reabrir un issue `blocked` desde la app es `issues::reopen_with_key`; `issues::reopen` con `HumanId` solo con el dueño (tests). Un test que inserta en `ledger_entries` necesita un `runs` real (FK). Al arrancar, server y worker llaman a `ak_store::verify_app_privileges` y abortan si la URL de la aplicación es la del dueño o un superusuario. `DATABASE_MAX_CONNECTIONS` (por defecto 10).
- En un Postgres paralelo (L-040) exportar también `AK_APP_DATABASE_URL` y `AK_ADMIN_DATABASE_URL` con el mismo puerto. `#[sqlx::test]` nombra la base con un hash de la ruta del test, así que dos worktrees que corren el mismo test contra el mismo servidor se borran la base uno al otro (L-047).
- `just lint`: `cargo fmt --all -- --check` + `cargo clippy --workspace --all-targets -- -D warnings`.
- `just lint-arch`: invariante 1 (`scripts/lint-arch.sh`). Revisa fuentes y `Cargo.toml` de los 8 crates del plano de control más `api`, `channels-slack` y `hooks` buscando endpoints de LLM, y el grafo real de dependencias (`cargo tree`, incluye transitivas y renombradas) buscando `ak-drivers`, `ak-gateway` o clientes externos de LLM. Falla con `crate:archivo:línea`.
- `just lint-arch`: invariante 1 (`scripts/lint-arch.sh`). Revisa fuentes y `Cargo.toml` de los 8 crates del plano de control más `api` (y `context`, que arma prompts sin llamar modelos) buscando endpoints de LLM, y el grafo real de dependencias (`cargo tree`, incluye transitivas y renombradas) buscando `ak-drivers`, `ak-gateway` o clientes externos de LLM. Falla con `crate:archivo:línea`.
- `just lint-arch-selftest`: prueba negativa de lint-arch sobre una copia temporal; corre en CI. Si se toca `scripts/lint-arch.sh`, correrlo.
- `just install-hooks`: activa `.githooks/pre-commit` (fmt --check + clippy). Correrlo una vez por clon.
- `just sandbox-build [tag]`: construye `infra/sandbox/Dockerfile` (default `ak-sandbox:dev`, arquitectura del daemon; `AK_SANDBOX_ARCH=amd64|arm64` la fuerza). Versiones, sha256 y digest de la base salen de `infra/versions.toml` vía `scripts/sandbox-build-args.sh`; nunca escribir números en el Dockerfile.
- `just sandbox-verify`: criterios de E0-S6. Dos builds (el segundo `--no-cache`) con sha256 y `--version` idénticos, gitleaks sobre el filesystem exportado, el filtro de Terraform contra `infra/sandbox/testdata/terraform-plan-300.txt` (40 destroy, 10 replace) y la prueba negativa de inmutabilidad del filtro como `agent`; al final borra `verify-a/b`. Requiere Docker y gitleaks. Correrlo tras cualquier cambio en `infra/sandbox/` o `versions.toml`.
- Pendiente, falla con mensaje: `just evals <perfil>` (E13-S1).
- Migraciones: `migrations/<AAAAMMDDhhmmss>_<nombre>.sql` (timestamp, para que ramas paralelas no choquen de número). Append-only: nunca editar una ya aplicada.

Convenciones del workspace:
- Los paquetes se llaman `ak-<directorio>` (`crates/domain` → `ak-domain`); los binarios son `ak-server`, `ak-worker` y `akctl` (paquete `ak-cli`). `ak-worker` y `ak-cli` son lib + binario: los tests usan la lib y construyen `WorkerConfig` a mano (sin `set_var`, L-056).
- Tests del worker (`crates/ak-worker/tests/e2e.rs`): `#[sqlx::test]` + `claude` falso con el escenario en `WorkerConfig::agent_env` (`FAKE_CLAUDE_SCENARIO`; `hang` exige `FAKE_CLAUDE_RECORD`), roles escritos en un tempdir y la tabla `crates/drivers/tests/fixtures/prices.toml`. Escenario `usage_limit_future` para pausas (la fecha fija de `usage_limit.jsonl` ya pasó, L-070).
- Agente en un worktree aislado (promovida de L-016): `git -C "<ruta literal>" <subcomando>` como comando simple; nada de `cd ... && git`, variables con la ruta, globs ni `cat >> archivo <<EOF` (la guarda los rechaza). Archivos con Write/Edit; ediciones mecánicas con `cd <ruta literal> && python3 - <<'EOF'` (sin git) o un script en el scratchpad corrido con `bash <script>`.
- Todo crate lleva `#![forbid(unsafe_code)]`, salvo `supervisor`, que usa `#![deny(unsafe_code)]` y habilita cada uso con `#[allow(unsafe_code)]` local más un comentario `SAFETY:`.
- Lints compartidos en `[workspace.lints]` del `Cargo.toml` raíz; cada crate hereda con `[lints] workspace = true`.
- Dependencias externas declaradas una vez en `[workspace.dependencies]`; cada crate usa `dep.workspace = true`. `ak-domain` no lee reloj ni genera ids (chrono sin `clock`, uuid sin `v4`/`v7`).
- Máquinas de estado en `ak-domain`: `impl StateMachine` con `apply` total (`match` por evento, listando todos los estados, sin `_`); los tests comparan contra tablas escritas a mano de `ARCHITECTURE.md §6`. Un cambio de transición toca código, tabla del test y §6 a la vez.
- Toolchain: Rust 1.92 (`rust-version` en el workspace; CI la fija con `dtolnay/rust-toolchain`).
- Persistencia: el SQL vive en `ak-store` (repositorios con `&mut PgConnection`, quien llama arma la transacción); `ak-scheduler` y demás orquestan. Los estados son enums de Postgres que espejan los de `ak-domain`; la conversión está en `crates/store/src/codec.rs` con `match` exhaustivo, y toda transición pasa por `apply` del dominio antes del `UPDATE`. Orden de locks: job → issue → run → contador `event_seq` (siempre último; ADR-0014); objetivos: objetivo → KR → `event_seq` (ADR-0026). Varias filas creadas en una misma transacción comparten `now()`: si el orden importa, columna `GENERATED ALWAYS AS IDENTITY` (L-150).
- Tests que capturan logs de `tracing` con `set_default` van en su propio binario de test (`crates/api/tests/logs.rs`, L-100).
- Tests de integración: `#[sqlx::test(migrator = "ak_store::MIGRATOR")]` (las migraciones están en la raíz, no en el crate). Los que prueban permisos o concurrencia inician sesión como la aplicación: `ak_store::connect_with(ak_store::app_options_for(&pool.connect_options())?, n)` (nunca `SET ROLE`: no es una frontera, L-045). Tiempo simulado con `ak_scheduler::Clock::Manual`. Métricas del scheduler: el `ak_telemetry::Metrics` que se le pasa a `Scheduler::new`.
- Pruebas negativas de `lint-arch-selftest`: las dependencias se inyectan como tablas con punto (`[dependencies.<crate>]`), que no chocan con un `[dependencies]` existente.
- Tests con Docker: `#[ignore = "requiere Docker ..."]`, ids únicos con contador además del reloj (L-080), guardas `Drop` que eliminan sus contenedores (etiqueta `ak.owner` propia) y matan los procesos que lanzaron (L-081). Nunca tocar contenedores ajenos.
- Tests que capturan logs de `tracing` con `set_default` van en su propio binario de test (L-121). En el scratchpad compartido, los scripts llevan el id de la historia en el nombre (L-120).
- Tests de `ak-drivers`: siempre con el `claude` falso (`crates/drivers/tests/fixtures/fake-claude` + `stream/*.jsonl`). Nunca ejecutar `claude -p` real en tests ni al verificar flags: solo `--version` y `--help` (ver `docs/reference/claude-code-headless.md`).
- Precios: `policies/prices.toml` (USD/MTok, invariante 7). Los tests de `ak-ledger` usan sus fixtures de `crates/ledger/tests/fixtures/`, no la tabla real.
- Riesgo (E6-S1): `ak-policy` es puro (`Classifier::classify_command`, `classify_terraform_plan`); las listas viven en `policies/risk.toml` y los casos en `policies/risk_cases.toml` (ambos borradores pendientes de revisión humana). Un caso nuevo del clasificador se agrega a `risk_cases.toml`, no al código de test. Ante la duda, hacia arriba: lo que no se puede probar R0/R1 es R2 `unknown`, y un R3 clasificado por debajo es el peor error (L-113).

## 1. REGLA DE ORO — Persistencia post-tarea (NO NEGOCIABLE)

> **Después de terminar CUALQUIER tarea, antes de cerrar la respuesta al usuario, actualizar SIEMPRE — en este orden:**
>
> 1. **Memoria persistente** (`/Users/mikelcarozzi/.claude/projects/-Users-mikelcarozzi-Documents-Desarrollo-IA-plataforma-agentes/memory/`) — agregar/actualizar entradas tipo `user`, `feedback`, `project`, `reference`.
> 2. **`LEARNINGS.md`** — registrar errores cometidos y resoluciones (bucle de mejora automática, ver §2).
> 3. **`CLAUDE.md`** — si la tarea reveló una nueva regla operativa, convención del proyecto, comando frecuente o decisión arquitectónica, agregarla acá.
> 4. **`docs/ROADMAP.md`** — actualizar siempre que se cierre un sprint, se planifique uno nuevo, o se reordenen sprints futuros. Es el roadmap vivo.
> 5. **Documentación / ADRs** — si la tarea cambió arquitectura, schemas, contratos o decisiones técnicas, actualizar `docs/adr/` o el `.md` canónico correspondiente.
> 6. **Artefactos del repo** — README de paquete tocado, OpenAPI specs, schemas, etc.

**Motivo (no olvidar):** Mikel ya perdió contexto valioso por sesiones cerradas sin persistir. Cada tarea sin actualización es deuda técnica que vuelve a aparecer la próxima sesión y obliga a re-explicar todo. La regla existe para que la próxima sesión arranque con TODO el conocimiento de la anterior.

**Cómo aplicar:**
- No depender solo del contexto de la conversación. Asumir que la sesión puede cortarse en cualquier momento.
- Si una decisión cuesta más de 5 minutos de discusión, capturarla en el archivo que corresponda **antes** de implementar.
- Al terminar una tarea, decir explícitamente al usuario qué se actualizó (1 línea: "Actualicé memoria + LEARNINGS + CLAUDE.md").

---

## 2. Bucle de mejora automática (patrón Boris Cherny)

> **Cada vez que cometas un error — y cada vez que el usuario te corrija — documentarlo en `LEARNINGS.md` con:**
>
> 1. **Síntoma** — qué hice mal o qué falló.
> 2. **Causa raíz** — por qué pasó (no superficial: la causa real).
> 3. **Regla** — qué haré distinto la próxima vez, en forma de instrucción ejecutable.
> 4. **Trigger** — cómo reconocer la situación en el futuro para aplicar la regla.

**Reglas del bucle:**

- **Documentar todo error**, incluso si parece menor. La acumulación es la que da el valor.
- **Si una regla en `LEARNINGS.md` se aplica más de 3 veces y es estable, promoverla a `CLAUDE.md`** como convención del proyecto. `LEARNINGS.md` es el laboratorio; `CLAUDE.md` es la doctrina.
- **Antes de empezar tareas no triviales, leer `LEARNINGS.md`**. Esto previene repetir errores ya documentados.
- **Si una regla resulta equivocada con nueva evidencia, marcarla `DEPRECATED`** y registrar por qué — no borrar, el histórico tiene valor.

**Formato de entrada en `LEARNINGS.md`:** ver template en cabecera de ese archivo.

---

## 3. Reglas de código
- **Idioma:** Comentarios y documentación interna en **español**. Identificadores (variables, funciones, tipos, crates) en **inglés**. Mensajes de la UI y de la CLI en español por defecto.
- **Comentarios:** por default, ninguno. Solo cuando el "porqué" no es obvio (constraint regulatorio, workaround, invariante sutil).
- **Topes duros en código, no en el prompt** (ADR-0034 §7): toda capacidad que deje a un agente crear trabajo futuro (issues, tareas periódicas, despertar a otro agente) lleva un intervalo mínimo, un máximo de elementos activos, un tope de profundidad y el disparador registrado en el evento.
- **Sin features especulativos.** No agregar abstracciones para "futuros casos". Tres líneas similares > abstracción prematura.
- **Tipos fuertes en todos los lados:** tipos exhaustivos en Rust (enums con `match` sin `_` comodín en máquinas de estado), Pydantic en Python, TypeScript estricto en `ui/`.
- **Rust:** `#![forbid(unsafe_code)]` en todos los crates salvo `supervisor`; clippy con `-D warnings`; errores con `thiserror` en librerías y `anyhow` solo en binarios.

### Agentes en paralelo (promovido desde L-083, L-094, L-110 y L-120)
- Cada agente usa un subdirectorio propio del scratchpad (`<historia>-<id corto>/`), nunca archivos sueltos con nombres genéricos (`env.sh`, `ak.sh`, `run.sh`). Los scripts que fijan entorno hacen `cd <worktree> || exit 1` y verifican el worktree antes de cada corrida.
- Cada agente usa su propio Postgres (`COMPOSE_PROJECT_NAME` y `AK_PG_PORT` propios) y lo baja con `down -v` al terminar. Nunca se tocan contenedores ajenos (`valenthir-*`, `agentkernel-postgres-1` ni `ak.owner` de otro).
- El coordinador preasigna a cada agente su número de ADR, su rango de LEARNINGS y su rango de timestamps de migración.
- **Nunca se escriben ni se manejan comandos peligrosos (casos de prueba de riesgo, payloads de ataque) a través de una shell**: ni here-docs, ni `echo`/`printf`, ni `eval`. Se escriben con la herramienta Write y solo se clasifican como texto. Los ataques que sí se ejecutan van dentro de un contenedor desechable, sin red y sin montar `~` (incidente del 2026-10-06, L-078).

## 4. Workflow operativo de cada tarea

Para cualquier tarea no trivial, seguir este flujo:

1. **Leer LEARNINGS.md** (prevenir repetir errores documentados).
2. **Leer el doc canónico relevante** (`docs/BACKLOG.md` define alcance y criterios de aceptación por historia; `docs/ARCHITECTURE.md` los contratos).
3. **Confirmar scope con el usuario** si la tarea es ambigua o destructiva. No asumir.
4. **Implementar** la unidad mínima útil — no inflar.
5. **Validar acceptance criteria** de la historia (el agente `qa` corre `just test` y `just lint`).
6. **Aplicar §1 — REGLA DE ORO**: actualizar memoria, LEARNINGS, CLAUDE.md, docs/artefactos. **Antes** de declarar la tarea terminada.
7. **Reportar al usuario** en 1-2 líneas: qué se hizo + qué se persistió.

---

## 5. Acciones destructivas / sensibles

**Siempre pedir confirmación antes de:**
- `git push --force`, `git reset --hard`, `git rebase` interactivo
- Borrar branches/tags
- `git push` a cualquier remoto (por ahora el historial git es solo local)
- Editar una migración ya aplicada (las migraciones son versionadas y append-only)
- Cambios en `policies/`, `roles/` o `infra/versions.toml` (invariante 7: PR revisado por humano)
- Downgrade de dependencias en `Cargo.toml`, `pyproject.toml` o `package.json`

**Nunca, sin permiso explícito:**
- `--no-verify` en commits
- Skip de pre-commit hooks

