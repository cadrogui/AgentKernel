# AgentKernel

Control plane para agentes de IA 100% autónomos que reciben objetivos medibles y deben cumplirlos, con el costo en tokens como función objetivo.

La idea en una línea: un sistema operativo con compilador JIT. El LLM es el intérprete lento para trabajo nuevo; todo lo recurrente se cristaliza en procedimientos deterministas, y la curva de tokens baja a medida que el sistema trabaja.

## Empezar

1. Leer `CLAUDE.md` (invariantes y reglas de trabajo) y `LEARNINGS.md`.
2. Leer `docs/ARCHITECTURE.md` para el mapa de componentes.
3. Tomar historias de `docs/BACKLOG.md` en el orden de `docs/ROADMAP.md`, empezando por E0-S1.

## Estructura

- `crates/`: todo el código Rust (plano de control y de ejecución). Workspace Cargo con 24 crates (`ak-<nombre>`, incluido `ak-telemetry`); la mayoría todavía son esqueletos.
- `scripts/`: `lint-arch.sh` (guarda del invariante 1) y su prueba negativa; `sandbox-build.sh`, `sandbox-build-args.sh` y `sandbox-verify.sh` (imagen del sandbox).
- `.githooks/`: pre-commit con fmt y clippy (`just install-hooks`).
- `.github/`: CI (`workflows/ci.yml`) y `CODEOWNERS`.
- `python/`: solo el adaptador de Teams y, si hace falta, el arnés del Agent SDK.
- `ui/`: dashboard en TypeScript (fase 3).
- `policies/`: Cedar, clases de riesgo, ruteo, precios.
- `roles/`: charter y configuración por rol.
- `infra/`: `versions.toml` (versiones y sha256 fijados), `sandbox/` (Dockerfile de la imagen del sandbox —con las herramientas fijadas, `git`, `make` y `cc` para compilar y probar proyectos en C como la auditoría de Limceron—, filtro de RTK para Terraform, hook de Bash del arnés `rtk/ak-rtk-hook.sh` y fixture de prueba).
- `docs/`: arquitectura, backlog, roadmap, ADRs, referencias y evals.

## Estado

E0-S1, E0-S2, E0-S3 y E0-S6 hechas (2026-10-06): workspace, CI, `lint-arch` y CODEOWNERS; Postgres 16 (`infra/docker-compose.yml`, `migrations/`, `just dev`, `just migrate`, `/health`); dominio y máquinas de estado en `ak-domain`; imagen del sandbox (`just sandbox-build`, `just sandbox-verify`; requiere Docker y gitleaks). Repo git local, sin remoto.

E9-S1: API HTTP v1 con OpenAPI y API keys; E9-S2: `akctl` por la API y rol administrativo para las keys (ver abajo). E7-S1 y E7-S3: adaptador de Slack por Socket Mode con hilos por issue y digest (`ak-slack`, ver abajo). E1-S1, E2-S3 y E2-S5: event log append-only con idempotencia y repositorios de issues, jobs y runs en `ak-store`; cola con leases, heartbeat, reaper y planificación por `issue_is_actionable` en `ak-scheduler`.
E9-S1: API HTTP v1 con OpenAPI y API keys; E9-S2: `akctl` por la API y rol administrativo para las keys (ver abajo). E10-S1: compilador de contexto por capas (ver abajo). E1-S1, E2-S3 y E2-S5: event log append-only con idempotencia y repositorios de issues, jobs y runs en `ak-store`; cola con leases, heartbeat, reaper y planificación por `issue_is_actionable` en `ak-scheduler`.

E1-S2, E1-S3 y E1-S4: ingress de webhooks en `crates/ingress` (ADR-0023), montado por `ak-server` bajo `/hooks`: GitHub (`/hooks/github`, HMAC y `X-GitHub-Delivery`), GitLab (`/hooks/gitlab`, `X-Gitlab-Token` e `Idempotency-Key`/`X-Gitlab-Event-UUID`, mismos kinds que GitHub; E12-S1, ADR-0071), hooks genéricos firmados (`/hooks/generic/<fuente>`, timestamp, nonce y JSON Schema por `kind`) y Alertmanager/Grafana (`/hooks/alertmanager`, `/hooks/grafana`, Bearer). Variables: `AK_GITHUB_WEBHOOK_SECRET[_FILE]` con `AK_GITHUB_SELF_LOGINS`/`AK_GITHUB_SELF_APP_IDS` y `AK_GITHUB_ALLOWED_REPOS` (lista obligatoria de `dueño/repo` separados por comas, ≤ 64, sin comodines ni duplicados; falla cerrado), `AK_GITLAB_WEBHOOK_TOKEN[_FILE]` con `AK_GITLAB_SELF_USERNAMES`/`AK_GITLAB_SELF_USER_IDS` y `AK_GITLAB_ALLOWED_REPOS` (lista obligatoria de `grupo/[subgrupos/]proyecto`, ≤ 64; GitLab manda `merge_request` en el webhook del pipeline solo en pipelines de MR, así que un proyecto tiene que correrlos para que un CI rojo despierte al agente), `AK_HOOK_SECRET_<FUENTE>[_FILE]`, `AK_HOOK_SCHEMAS_DIR` (`policies/hooks`), `AK_ALERTMANAGER_TOKEN[_FILE]`, `AK_GRAFANA_TOKEN[_FILE]` y `AK_INGRESS_MAX_BODY_BYTES` (1 MiB). Contrato del emisor de hooks en `crates/ingress/src/hooks.rs`.

E1-S5, E2-S1 y E2-S2 (ADR-0020): outbox transaccional y bus `LISTEN/NOTIFY` con consumidores idempotentes (`ak_store::bus`); router por contenido con reglas en TOML (`ak-rules`, tabla de producción `policies/routing.toml`, valor por defecto de `AK_ROUTING_FILE`; los tests usan la copia `crates/rules/fixtures/routing.toml`); relación evento ↔ issue ↔ job (`issue_events`) y coalescing por ventanas por rol y clase. `ak-server serve` corre el relay y el router (una tabla ausente o inválida impide arrancar).

E2-S4 y deuda del riesgo 3a (ADR-0031): el checkout ordena por prioridad efectiva calculada en SQL (severidad y mención humana que declara la regla del router, prioridad del issue/objetivo y aging por minuto de espera) y respeta topes de corridas simultáneas por rol y por tenant; `job_dispatchable(job, ahora)` es el predicado SQL donde otras historias excluyen roles o issues. Cada consumo del bus deja `bus.consumed` en el log y `ak-server` corre un reconciliador que re-enruta en seco una muestra de lo consumido por el router y alerta (`router.decision_mismatch`, `router_reconcile_mismatches_total`) si la decisión registrada no es la de la tabla. Variables del server: `AK_RECONCILE_INTERVAL_SECS` (300), `AK_RECONCILE_SAMPLE` (200), `AK_RECONCILE_LOOKBACK_SECS` (86400).
E12-S4 (ADR-0032): hooks salientes en `crates/hooks` (`ak-hooks`). Un humano registra el destino con el rol administrativo (`akctl hooks add|disable`); `ak-server serve` encola una entrega por suscripción con el consumidor del bus `hooks.outbound` y las despacha en orden por suscripción, firmadas (`X-AK-Signature: sha256=<hex>` = HMAC-SHA256 de `<X-AK-Timestamp>.<cuerpo>`, más `X-AK-Event-Id`, `X-AK-Delivery-Id`, `X-AK-Event-Kind`), con backoff exponencial y DLQ (`akctl hooks dlq`, `GET /v1/hooks/dead-letters`). Variables de `ak-server`: `AK_OUTHOOK_SECRET_<NOMBRE>[_FILE]` (secreto de firma por suscripción; sin él la suscripción no se despacha), `AK_HOOKS_ALLOW_CIDRS` (allowlist de la guarda SSRF; por defecto solo IPs públicas), `AK_HOOKS_ALLOW_HTTP` (`false`: solo https), `AK_HOOKS_MAX_ATTEMPTS` (10), `AK_HOOKS_BACKOFF_BASE_MS` (5000), `AK_HOOKS_BACKOFF_MAX_MS` (3600000), `AK_HOOKS_TIMEOUT_MS` (10000), `AK_HOOKS_MAX_RESPONSE_BYTES` (65536) y `AK_HOOKS_INTERVAL_MS` (1000). Sin redirects. El receptor verifica con `ak_hooks::verify_signature` (o el mismo HMAC) y deduplica por `X-AK-Event-Id` (la entrega es al menos una vez).

E5-S5 (ADR-0036 §3): `ak-server` revisa una vez por semana si algún modelo de `policies/prices.toml` o de los roles se retira, contra la fuente oficial (`[model-deprecations]` de `infra/versions.toml`, protegido: sin esa sección emite `model.retirement_check_failed` con `not_configured`). Emite `model.retirement_scheduled` (tiempo real con 30 días o menos) y nunca cambia modelos ni precios. Variables: `AK_RETIREMENT_CHECK=off`, `AK_VERSIONS_FILE`, `AK_PRICES_FILE`, `AK_RETIREMENT_INTERVAL_SECS` (604800), `AK_RETIREMENT_TICK_SECS` (3600), `AK_RETIREMENT_ALLOW_FILE=true` (acepta una fuente `file://`, solo tests y demos). `just demo` lo apaga (`AK_RETIREMENT_CHECK=off`) para no salir a la red. La descarga https no sigue redirecciones y corta en 2 MiB.

E5-S4 (ADR-0056): `akctl stats [--period day|month|all]` y `GET /v1/stats` muestran, del tenant y por rol, los tokens ponderados por issue entregado, la lectura de cache sobre el prompt, los wakes ociosos (deben ser 0), las corridas sin progreso y los bytes que recortó RTK. Salen de la función SQL `role_efficiency` (ledger + corridas + issues). `ak-server` emite una vez por día y tenant con actividad un `efficiency.daily` con las cifras del día UTC anterior, y el adaptador de Slack lo manda como "Digest diario de eficiencia" con una plantilla (sin LLM, sin asientos en el ledger). Variables: `AK_EFFICIENCY_DIGEST=on|off` (por defecto `on`; otro valor no arranca) y `AK_EFFICIENCY_DIGEST_TICK_SECS` (900). `--period day` es el día en curso; el digest, el día anterior completo.

Primer uso de un clon (requiere Docker en marcha): `just install-hooks`, luego `just lint`, `just test` y `just lint-arch`. `just dev` levanta Postgres y server, y el worker solo si `AK_CLAUDE_BIN` está definido; `curl localhost:8080/health` responde 200 y `curl localhost:8080/metrics` expone las métricas base (E0-S4, `crates/telemetry`). Para exportar trazas, definir `OTEL_EXPORTER_OTLP_ENDPOINT` apuntando a un collector OTLP/HTTP.

## Esqueleto de punta a punta (ADR-0018)

`just demo` levanta la base, migra, crea una key de la demo con el rol administrativo, arranca `ak-server` en un puerto libre, crea un issue con `akctl` (por la API), corre `ak-worker --until-idle` con el `claude` **falso** (`crates/drivers/tests/fixtures/fake-claude`, rol fixture de `crates/ak-worker/tests/fixtures/roles/`) y muestra `akctl status`: el issue queda `done`, la corrida `finished` y el ledger con sus asientos. Al salir apaga el server y revoca la key. No llama a ningún modelo.

## Evals (E13-S1, ADR-0063)

`just evals <perfil>` corre `evals/profiles/<perfil>.toml` sobre el set fijo de `evals/issues/` con la plataforma real (worker, verificadores, ledger) en una base `ak_evals_*` propia que se borra al terminar, y deja `docs/evals/reports/<perfil>.json` y `.md` con, por rol, casos, entregados, tasa de éxito, tokens ponderados por issue entregado (tabla congelada `evals/baseline/prices.toml`), dispersión entre repeticiones, wakes ociosos y la diferencia contra `evals/baseline/baseline.toml` (cuando E0-S5 lo escriba). `fake-host` y `fake-docker` usan el `claude` **falso**; la CLI real exige `claude = "cli"` en el perfil, `AK_EVALS_ALLOW_REAL_MODEL=1` y `AK_EVALS_CLAUDE_BIN`. Detalle en `docs/evals/README.md`.

## `akctl` (E9-S2, ADR-0024)

Lecturas y operaciones van por la API con una key (`AK_API_URL`, por defecto `http://127.0.0.1:8080`, y `AK_API_KEY`): misma auth, scopes, tenant y auditoría que cualquier cliente. La administración de keys va directo a la base con el rol administrativo `agentkernel_admin` (`AK_ADMIN_DATABASE_URL`; tenant `AK_TENANT_ID`, por defecto el interno), el único que puede crear o revocar keys. `--json` en cualquier posición (en `events replay`, una línea JSON por evento).

```text
akctl status                                         resumen del tenant de la key
akctl issues [--state <s>] [--role <r>] [--limit <n>]
akctl issue create --role <rol> --title <t> [--body <b>] [--verify-cmd <cmd>] [--max-attempts <n>] [--priority <n>] [--repo <dueño/repo>]
akctl issue show <id>
akctl issue reopen <id> [--comment <respuesta>]      reapertura humana de un blocked (operate)
akctl runs [--issue <id>] [--limit <n>]
akctl cache <run_id>                                 por qué la corrida no aprovechó el cache (E10-S4)
akctl stats [--period day|month|all]                 day y month: calendario UTC
akctl events replay [--after <seq>] [--kind <k>] [--limit <n>]
akctl approvals [--state requested|approved|rejected|expired|superseded]   pedidos R3 (E6-S3)
akctl approval show <id>                             comando, entrada, hash, recurso y vencimiento
akctl approve <id> --hash <sha256> [--confirm <recurso>] [--comment <c>]   key approve (humano = dueño)
akctl reject <id> --hash <sha256> [--changes] [--comment <c>]
akctl issue create --role <rol> --title <título> --body <cuerpo> [--verify-cmd <cmd>] [--max-attempts <n>] [--priority <n>] [--repo <dueño/repo>]
akctl status [--json]
akctl key create --owner <humano> --scopes <read,operate,approve> [--label <texto>]
akctl key revoke <prefijo> --by <humano>
akctl hooks add --name <n> --url <https://...> --kinds <issue.*,run.finished> --by <humano>   rol administrativo
akctl hooks disable <nombre> --by <humano>                                                   rol administrativo
akctl credentials sync --file policies/credentials.toml --by <humano>                         rol administrativo
akctl hooks dlq [--limit <n>]                        entregas de hooks salientes que agotaron sus intentos (read)
```

Presupuestos y breaker (E5-S2, E5-S3, ADR-0022): el scheduler no despacha un alcance (tenant, objetivo o rol) con el presupuesto del período agotado; el issue queda `paused` (`budget_hard`) y vuelve solo cuando el presupuesto alcanza. Avisos únicos por período: `budget.soft_threshold` (80%) y `budget.exhausted`. `akctl budget set` no usa la conexión de la aplicación (que no puede subir sus límites): exige `AK_OPERATOR_DATABASE_URL`, un usuario miembro de `agentkernel_operator` (en dev sirve la URL del dueño). El breaker pausa un issue tras 3 corridas sin progreso o 3 fallidas, y un rol ante un pico de tokens (> 3 × p95) o 5 fallos seguidos; solo un humano lo resetea, con `AK_OPERATOR_DATABASE_URL` (`breaker.reset` con el actor; la app no tiene permiso). Umbrales por rol en `[breaker]` del `roles/<rol>.toml` (`no_progress_runs`, `consecutive_failures`, `role_consecutive_failures`, `token_spike_factor`, `p95_window`, `p95_min_samples`; `0` desactiva). `akctl status` lista los roles en pausa (breaker o cuota de suscripción, persistidas).

```text
akctl budget [--json]
akctl budget set --scope <tenant|objective:<uuid>|role:<rol>|procedure:<nombre>> --period <day|month> \
                 --limit <tokens ponderados> --actor <humano> [--cost-limit <µUSD>] [--soft <pct>] [--hard <pct>]
akctl breaker reset (--issue <id> | --role <rol>) --actor <humano>
```

`akctl pause|resume (--role <rol> | --issue <id>)` (E7-S4, ADR-0060) va por la API con una key `operate`: pausa a mano un rol (nadie toma sus jobs) o un issue en cola, y `resume` levanta solo esa pausa (no la del breaker ni la de cuota). El humano que queda en `role.paused`/`issue.paused` es el dueño de la key. El server necesita `AK_OPERATOR_DATABASE_URL`; sin ella responde 503.

Parada de emergencia de la plataforma (ADR-0075): detiene el despacho nuevo del tenant y la emisión de credenciales del broker (excepto `issue_verification_credential` para rollback de `canary`) hasta que un humano la levante. En desarrollo, `just db-up` aprovisiona el usuario LOGIN `agentkernel_op` miembro de `agentkernel_operator` desde `AK_OPERATOR_DATABASE_URL` (por defecto `postgres://agentkernel_op:agentkernel_op@127.0.0.1:5433/agentkernel`); `just dev` y `just demo` la pasan a `ak-server` y la quitan de `ak-worker`.

```text
akctl halt --reason <motivo> [--json]                       # API (key operate); idempotente (salida 0)
akctl resume-all [--reason <motivo>] [--json]               # API (key operate); idempotente (salida 0)
akctl halt --reason <motivo> --direct --actor <humano>      # respaldo directo a Postgres (AK_OPERATOR_DATABASE_URL)
akctl resume-all [--reason <motivo>] --direct --actor <humano>
```

Con la plataforma parada, `akctl status` imprime al principio el encabezado `PLATAFORMA PARADA desde <RFC3339> por <humano>: <motivo>` (con el texto saneado) y `akctl status --json` expone `stats.platform_halt`. Los eventos `platform.halted` y `platform.resumed` salen en tiempo real por `ak-notify` y `GET /metrics` expone `platform_halted{tenant}`.

`akctl policy check --role <rol> --env <entorno> --tool Bash --input '{"command":"..."}' [--approval-id <id>] [--json]` decide localmente, sin red, con las políticas Cedar de `policies/` (`AK_POLICIES_DIR`; rol y entorno también por `AK_ROLE`/`AK_ENV`): sale 0 si es allow, 4 si es deny y 8 si requiere aprobación (E6-S2, ADR-0038). `ak-server` valida las mismas políticas al arrancar y no arranca si alguna es inválida. `key create` imprime la key en texto plano a propósito, solo en stdout (con `--json`, `{id, prefix, token}`; el aviso va a stderr): es la única vez que se muestra.

`hooks add` valida la URL como el despachador (https salvo `AK_HOOKS_ALLOW_HTTP=true`, sin credenciales ni fragmento, y una IP literal interna se rechaza salvo `AK_HOOKS_ALLOW_CIDRS`) e imprime la variable donde `ak-server` espera el secreto (`AK_OUTHOOK_SECRET_<NOMBRE>`); los kinds son exactos o `familia.*` de `issue`, `run`, `approval` y `objective`.

Códigos de salida: 0 ok, 1 falla (red, base, 5xx), 2 uso o configuración (también 400/422), 3 sin autenticar (401), 4 sin scope (403), 5 no existe (404, key a revocar o hook a deshabilitar inexistente), 6 conflicto (409), 7 pendiente (subcomando sin historia o 501).

`ak-server` y `ak-worker` nunca reciben `AK_ADMIN_DATABASE_URL`: abortan si está en su entorno y si su URL de aplicación puede crear keys o pertenece a `agentkernel_operator` (`just dev` y `just demo` la quitan con `env -u`). Además, `ak-worker` nunca recibe `AK_OPERATOR_DATABASE_URL` y aborta si está en su entorno (`just dev` y `just demo` la quitan al worker, manteniéndola disponible para `ak-server`).
## Objetivos y key results (E8-S3, ADR-0026)

Un objetivo lo define un humano y su progreso lo calcula código. Definir, agregar KR y cerrar son funciones de la base que la aplicación **no** puede ejecutar: solo el rol `agentkernel_operator`. `ak-server` las llama con `AK_OPERATOR_DATABASE_URL` (un usuario LOGIN miembro de ese rol); sin la variable, esos endpoints responden 503. Hoy "humano" es el dueño de una key `operate`.

```text
akctl objectives [--status active|done|closed] [--limit <n>]
akctl objective show <id>
akctl objective create --title <t> --owner-role <rol> --kr '<métrica> <op> <target> <fuente> <consulta>' [--kr ...]
                       [--description <d>] [--deadline <RFC 3339>] [--stall-after-runs <n>] [--stall-after-days <n>]
akctl objective kr add <id> --metric <m> --op '<' --target 300 --source verifier|prometheus|forge --query <q>
akctl objective close <id>
akctl memory list [--role <r>] [--project <p>] [--kind <k>] [--q <texto>] [--all]
akctl memory purge --role <r> --project <p> [--id <id>]   # key operate; evento memory.purged
akctl issue create ... --objective <id>
```

Fuentes: `verifier` (`issues_done` o `issues_done_pct` de los issues vinculados, que llegan a `done` solo verificados), `prometheus` (consulta instantánea a `AK_PROMETHEUS_URL`: sin redirecciones, cuerpo ≤ 1 MiB, timeout 10 s) y `forge` (sin conector todavía: el KR queda con `last_error`). El worker recomputa el objetivo tras cada corrida de un issue vinculado y todos los activos cada `AK_OBJECTIVES_RECOMPUTE_SECS`. Sin progreso en `stall_after_runs` corridas (5) o `stall_after_days` días (7) emite `objective.stalled` una vez, con la notificación; con todos los KR cumplidos el objetivo pasa a `done` y emite `objective.done`. Cada cambio de un KR emite `key_result.changed`. Ninguno de estos eventos crea corridas.

### Planificación por objetivo (E8-S4, ADR-0054)

Apagada salvo que server y worker tengan `AK_PLANNING_ROLE` (el rol del planner, p. ej. `planner`; borrador en `roles/planner.toml.example`). Con ella, el consumidor `planner` del bus decide en código cuándo planificar: `objective.created` (una vez), `objective.stalled`, `key_result.added`, un `key_result.changed` que pasa de cumplido a no cumplido y `objective.exhausted` (todos los issues cerrados sin cumplir los KR). Topes: `AK_PLANNING_MIN_INTERVAL_SECS` (3600, 60..=604800), `AK_PLANNING_MAX_PLANS` (5 por objetivo, máx. 20) y `AK_PLANNING_MAX_ISSUES` (10 activos por objetivo, máx. 25); un valor inválido impide arrancar. La planificación es un issue del rol vinculado al objetivo (su costo se atribuye al objetivo); el planner responde un JSON `{"issues": [{title, body, acceptance[], role, risk_hint?, depends_on?}]}` que la plataforma valida: si no cumple, un reintento con el error en L2 y después `planning.failed`. Los issues se crean al cerrar la planificación; los que dependen de otros despiertan cuando sus dependencias quedan `done`.

## API HTTP v1 (E9-S1, ADR-0021)

`ak-server serve` monta la API en `/v1` (contrato: `docs/openapi.json`, también en `GET /openapi.json`). Auth con `Authorization: Bearer <key>` (el esquema no distingue mayúsculas; dos headers `Authorization` dan 401); la key la crea `akctl key create` (rol administrativo) y se muestra **una sola vez** (en la base queda solo su SHA-256). Scopes: `read` lee; `operate` crea issues y reabre los `blocked` (la base verifica el secreto de la key y registra su `owner` como humano, con `key_id`/`key_prefix`, en `issue.reopened`); `approve` decide aprobaciones R3 (hasta E6-S3 responde 501). `operate` y `approve` implican `read`. Sin key válida, 401 (también en `/v1/` y rutas inexistentes); sin el scope, 403; recurso inexistente o de otro tenant, 404.

```bash
key=$(AK_ADMIN_DATABASE_URL=postgres://agentkernel_admin:agentkernel_admin@127.0.0.1:5433/agentkernel \
  target/debug/akctl key create --owner yo@example.com --scopes read,operate)
curl -s -H "Authorization: Bearer $key" localhost:8080/v1/issues?limit=10
curl -s -H "Authorization: Bearer $key" -H 'content-type: application/json' \
  -d '{"role":"dev","title":"Arreglar CI"}' localhost:8080/v1/issues
```

Recursos: `issues` (listar con `state`/`role`/`objective_id`, ver, crear con `objective_id` y `repo` opcionales —`repo` se valida contra `AK_REPOS_FILE` del server, por defecto `<AK_POLICIES_DIR>/repos.toml`; si no está registrado o el registro está vacío responde 422, y un archivo explícito ausente o inválido impide arrancar `ak-server`—, `reopen`, y el hilo de cada canal en `threads/{slack|teams}`), `objectives` (listar con `status`, ver, crear con sus KR, agregar KR, cerrar), `key_results/{id}`, `runs`, `ledger`, `events`, `stats` (`?period=day|month|all`: issues por estado, corridas por resultado, issues entregados, ledger y ponderados por issue entregado), `roles` (los `*.toml` de `AK_ROLES_DIR`; sin la variable la lista es vacía) y `approvals/{id}/approve|reject`. Paginación: `limit` (1..200) y `cursor` = `next_cursor` de la página anterior. Tras cambiar `crates/api`, `just openapi` regenera `docs/openapi.json` (un test falla si quedó viejo).

Variables del worker: `AK_APP_DATABASE_URL` (obligatoria; conexión de la aplicación, nunca `AK_ADMIN_DATABASE_URL` ni `AK_OPERATOR_DATABASE_URL`), `AK_CLAUDE_BIN` (obligatoria, ruta absoluta, sin default), `AK_ROLES_DIR` (obligatoria; carga `*.toml`), `AK_PRICE_VERSION` (obligatoria; `git_sha` de la tabla), `AK_ENV` (obligatoria: `dev`, `staging` o `prod`; sin default desde E3-S2/H17; la usan el PEP y el broker), `AK_PRICES_FILE` (`policies/prices.toml`), `AK_ROUTING_FILE` (tabla de ruteo, por defecto `policies/routing.toml`; ausente o inválida, el worker no arranca), `AK_WORKSPACES_DIR` (`<temporal del sistema>/ak-workspaces`), `AK_MAX_RUNS_PER_DAY` (5, de 0 a 1000), `AK_RUN_TIMEOUT_SECS` (1800, si el rol no fija `run_timeout_secs`), `AK_VERIFY_TIMEOUT_SECS` (300), `AK_LEASE_TTL_SECS` (60), `AK_LEASE_GRACE_SECS` (10), `AK_POLL_INTERVAL_MS` (1000), `AK_HALT_POLL_INTERVAL_MS` (2000, acotado 200..=10000; intervalo de sondeo de la parada de emergencia en corridas vivas, ADR-0075 §5), `AK_LEDGER_RETRIES` (5) y `AK_LEDGER_RETRY_BASE_MS` (500), `AK_AGENT_ENV` (nombres que pasan al agente además de `PATH`; ningún valor de 8 o más caracteres puede coincidir con texto que el worker clasifica, porque la redacción lo reemplaza; no puede nombrar una `AK_CRED_*`; aparte, la plataforma fija `GIT_AUTHOR_*`/`GIT_COMMITTER_*` por rol como `AgentKernel (<rol>)` y `<rol>@agents.agentkernel.local` sin redactarlos, H40/ADR-0074), `AK_WORKER_ID` (fijarlo estable: al reiniciar, el worker reconoce y cierra sus corridas huérfanas; obligatoria con `AK_SANDBOX=docker`, donde también reconoce sus contenedores y herramientas largas, H25), `AK_TENANT_ID`, `AK_PROMETHEUS_URL` (fuente de los KR `prometheus`, del verificador `canary` y del resumen de alertas; opcional) y `AK_OBJECTIVES_RECOMPUTE_SECS` (3600). Sandbox (E3-S1, ADR-0019): `AK_SANDBOX` (obligatoria, `host|docker`, sin default), y en modo docker `AK_SANDBOX_IMAGE` (`ak-sandbox:dev`), `AK_SANDBOX_CPUS` (2), `AK_SANDBOX_MEMORY` (`2g`, sin swap), `AK_SANDBOX_PIDS` (512), `AK_SANDBOX_NETWORK` (`none`; si no, una red interna) y `AK_SANDBOX_PROXY` (proxy de egress con lista blanca), más `AK_DOCKER_BIN` (`docker`). Trazas (E3-S5, ADR-0028): `AK_TRACES_DIR` (`<temporal del sistema>/ak-traces`, fuera de `AK_WORKSPACES_DIR`; object store local; `ak-server` necesita la misma ruta para `GET /v1/runs/{id}/trace`), `AK_TRACE_RETENTION_DAYS` (30), `AK_TRACE_MAX_BYTES` (64 MiB por traza) y `AK_TRACE_MAX_LINE_BYTES` (1 MiB por línea; lo que pasa se reemplaza por un marcador `ak_truncated` con el tamaño original). Prioridad y bulkheads (E2-S4, ADR-0031): `AK_PRIORITY_AGING_PER_MIN` (10, máx. 1000), `AK_ROLE_MAX_CONCURRENCY` (`dev=3,sre=2`), `AK_DEFAULT_ROLE_MAX_CONCURRENCY` y `AK_TENANT_MAX_CONCURRENCY` (enteros 1..1000; sin ellas, sin tope). La base cuenta las corridas de todos los workers: conviene que todos usen los mismos valores. Agrupación por TTL (E2-S6, ADR-0041): `AK_ROLE_TTL_POLICY` (`dev=1h,sre=auto`; `5m`, `1h` o `auto`), `AK_TTL_BATCH_WINDOW_SECS` (600, máx. 3600) y `AK_TTL_BATCH_MIN` (3, 1..1000); un rol que no está no se agrupa y el worker publica la política en la base al arrancar (sin la variable no publica nada; si difiere de la vigente, avisa y la reemplaza). Resume vs handoff (E4-S4, ADR-0051): `AK_RESUME_MAX_CONTEXT_TOKENS` (60000, máx. 1000000; 0 apaga la reanudación), tope del contexto acumulado de la sesión anterior para reanudarla con `--resume`. Cuota de la suscripción (E4-S6, ADR-0033): `AK_QUOTA_POLICY_FILE` (`policies/quota.toml`, opcional; secciones `[five_hour]` y `[weekly]` con `warn`, `reserve` y `defer_window_secs`; sin el archivo rigen 0,80/0,95/15 min y 0,70/0,90/15 min). Las corridas cortadas por cuota no cuentan para `AK_MAX_RUNS_PER_DAY`. Failover crítico a la API (E4-S7, ADR-0059): sección `[failover]` del mismo archivo, `critical_to_api` (`false`) y `max_runs_per_hold` (2, 1..10); necesita un perfil `anthropic_api` con `api_key_credential` en el rol, esa credencial en el catálogo del broker y un presupuesto que alcance al issue (ejemplo en `policies/quota.toml.example`). PEP del sandbox (E6-S5, ADR-0045, solo en docker): `AK_POLICIES_DIR` (`policies`; si no carga, la corrida no arranca). La imagen tiene que traer `/usr/local/bin/ak-pep`: el worker en docker no arranca sin él. Credenciales (E3-S2, ADR-0048): el rol declara `credentials = ["<nombre del catálogo>", ...]`; el worker las pide al broker y las inyecta como variables del proceso de la corrida (nunca al verificador). El proveedor estático (solo desarrollo, prohibido con `AK_ENV=prod`) lee un archivo por nombre de `AK_CREDENTIALS_DIR` o, sin ella, `AK_CRED_<NOMBRE>` del entorno del worker (`github-dev` → `AK_CRED_GITHUB_DEV`); `AK_AGENT_ENV` no puede nombrar una `AK_CRED_*`. Si un rol declara credenciales, el worker necesita `AK_POLICIES_DIR` válido también en modo host y el catálogo cargado (`akctl credentials sync`, que con un archivo vacío exige `--allow-empty`); al arrancar tampoco inicia si alguna credencial del rol (o `api_key_credential` de un perfil, o brazo de experimento) tiene `ttl_secs` en el catálogo menor que el tope de corrida del rol (`run_timeout_secs` o `AK_RUN_TIMEOUT_SECS`) o si ese tope supera los 3600 s del broker (H18, T-15); una credencial negada deja el issue `blocked` con `credential_denied`. Saga R3 (E6-S3, ADR-0047): `AK_APPROVAL_TIMEOUT_SECS` (3600, 60..604800): plazo para decidir; al vencer, la aprobación pasa a `expired` y el issue a `blocked` (el timeout rechaza). Canary (E8-S2, ADR-0058): un rol con un verificador `kind = "canary"` no arranca sin `AK_PROMETHEUS_URL` (los SLO de la ventana) y su `credential` pasa por el broker como cualquier otra (catálogo, `credentials.cedar` y el secreto en el proveedor); `kubectl` corre en el sandbox del verificador y el rollback no pide aprobación. Herramientas largas (E3-S4, ADR-0057, solo en docker): `AK_LONG_TOOLS_FILE` (`<AK_POLICIES_DIR>/long_tools.toml`, opcional; inválida o explícita y ausente, no arranca), `AK_TOOL_MAX_CONCURRENCY` (2, 1..8: herramientas simultáneas del worker, el resto espera en cola), `AK_TOOL_MAX_SECS` (3600, 1..7200: tope del plazo de cualquier herramienta) y `AK_TOOL_MAX_LOG_BYTES` (8 MiB, 4 KiB..64 MiB: el log se recorta en el sandbox). El log completo de una herramienta se pide con `GET /v1/tool-jobs/{id}/log` (`ak-server` con el mismo `AK_TRACES_DIR`). Paquete de incidente (E12-S2, ADR-0070, solo roles con `[context] incident = true` e issues nacidos de una alerta): `AK_PROMETHEUS_URL` (resumen de la métrica de la alerta, `g0.expr` del `generatorURL`), `AK_LOKI_URL` (errores de log; opcional), `AK_ENRICH_LOKI_QUERY` (con `{service}`; por defecto `{service="{service}"} |~ "(?i)(error|exception|panic|fatal)"`), `AK_ENRICH_CALL_TIMEOUT_MS` (4000) y `AK_ENRICH_DEADLINE_MS` (8000, máx. 9500). Sin ellas el paquete sale solo del log y del modelo del mundo; se arma una vez por issue y se guarda en `incident_packages`. Experimentos A/B (E13-S2, ADR-0073): `AK_EXPERIMENTS_FILE` (opcional y protegido; sin ella no hay experimentos; inválida, no arranca; borrador en `policies/experiments.toml.example`). Router de modelos (E11-S2, ADR-0072): `AK_MODEL_ROUTING_FILE` (opcional; sin ella, apagado; inválida, el worker no arranca; borrador en `policies/routing_models.toml.example`). Loop propio (E11-S1, ADR-0069): `AK_OWN_LOOP_FILE` (`<AK_POLICIES_DIR>/own_loop.toml`, opcional y protegido; explícita y ausente, no arranca). Sin el archivo o con `enabled = false`, un rol con un perfil `harness = "own_loop"` no carga; el archivo fija además `api_url`, `max_tokens`, `tool_timeout_secs` y `max_tool_output_bytes` (borrador en `policies/own_loop.toml.example`). El perfil necesita `provider = "anthropic_api"` y `api_key_credential` (credencial del broker); el PEP corre en el host también en modo host. Registro de repositorios (ADR-0074 §1): `AK_REPOS_FILE` (`<AK_POLICIES_DIR>/repos.toml`, opcional y protegido; explícita y ausente o inválida, ni `ak-server` ni `ak-worker` arrancan; borrador en `policies/repos.toml.example`), declara los repositorios gestionados por la plataforma (`origin` local absoluto o `https://`, `default_branch` y `publish_credential` opcional, que nunca puede aparecer en `credentials` de un rol). Espejo en el host (ADR-0074 §2): `AK_REPOS_DIR` (ruta absoluta sin `..`, sin valor por defecto, obligatoria si el registro tiene al menos un repo y disjunta de `AK_WORKSPACES_DIR`, donde se guardan los espejos bare en `<AK_REPOS_DIR>/<dueño>/<repo>.git` con permisos `0700`) y `AK_REPO_GIT_TIMEOUT_SECS` (300, 10..=3600; plazo total único por llamada sobre el espejo, incluida la espera del candado por repo y todas las operaciones `git`, así como el barrido de temporales `.save-*` huérfanos y la compactación conservadora del espejo al arrancar).
Verificadores (E8-S1, ADR-0042): `[[verifiers]]` del rol (`command`, `diff`, `github_checks`, `gitlab_checks`, `canary`, `findings`) corren en el sandbox de la corrida con menos privilegios que el agente; la base de un `diff` se fija antes de lanzar al agente (un id de commit en el rol, o una rama si el repo ya existe al empezar; si no, `diff_unavailable`/`base_unpinned`) y el diff corre con un `GIT_DIR` propio que ignora la configuración, excludes, atributos y `refs/replace` del agente; `AK_VERIFY_TIMEOUT_SECS` es el tope si el verificador no declara `timeout_secs`. `AK_GITHUB_API_URL` (`https://api.github.com`), `AK_GITHUB_TOKEN` (opcional, solo lectura de checks; nunca se loguea) y `AK_CI_POLL_SECS` (15). `gitlab_checks` (E12-S1, ADR-0071: `repo` con subgrupos y `required_jobs = ["test"]`) lee los jobs del último pipeline del commit en `AK_GITLAB_API_URL` (`https://gitlab.com/api/v4`) con `AK_GITLAB_TOKEN` (opcional, `read_api`); `[merge]` todavía exige un `github_checks`. E8-S8: `AK_PUSH_WEBHOOK_GRACE_SECS` (300; cuánto después del fin de la corrida puede llegar el webhook de un push suyo) y `AK_GITHUB_SELF_APP_IDS` (opcional, los mismos ids que ingress: un `required_checks` atado a una de esas apps no arranca el worker). El `diff` también compara la base contra cada commit que empujó la corrida (`repo` opcional lo acota) y acepta `max_changed_bytes`; `required_checks` es `[{ name, app_id }]` y es obligatorio para un cambio R2.

Merge autónomo (E8-S5, ADR-0052): un rol con `[merge]` (`credential`, `method`) espera en `merging` hasta que la forja confirme el merge con su webhook. `AK_GITHUB_SELF_LOGINS` (obligatoria con algún `[merge]`: la identidad del agente, la misma de ingress; su aprobación no cuenta como revisión humana y un merge suyo que la plataforma no pidió no cierra el issue), `AK_MERGE_CONFIRM_TIMEOUT_SECS` (1800) y `AK_MERGE_POLL_SECS` (15). Las rutas que exigen revisión humana están en `policies/merge.toml` y qué se mergea solo, en `policies/merge.cedar`.

Revisión manual de PRs (`awaiting_pr`, T-18c, ADR-0077): cuando un rol sin `[merge]` abre o reutiliza un PR en GitHub y pasa la verificación, el issue queda en estado `awaiting_pr` (visible como `waiting/review`, listable con `akctl issues --state awaiting_pr`), conserva activa su huella `github:pr:<repo>#<n>` y **no** cuenta como entregado hasta que una persona mergee el PR. Variables: `AK_PR_REVIEW_MIN_INTERVAL_SECS` (300, 0..=3600; intervalo mínimo entre wakes de revisión y ventana de agrupación desde el primer comentario pendiente) y `AK_PR_STALE_NOTIFY_SECS` (259200 = 3 días, 0 apaga el aviso `pr_watch.stale`, techo 7776000 = 90 días).
- **Requisito de despliegue:** la plataforma debe publicar siempre con una identidad dedicada (una GitHub App o una cuenta bot aparte), **nunca con el usuario personal de quien revisa y mergea**; si se usa una GitHub App, el login de su bot (`<slug>[bot]`) debe figurar en `AK_GITHUB_SELF_LOGINS` (si coincide con el revisor, sus revisiones se anotan como eco propio y sus merges bloquean el issue).
- **Regla para quien revisa:** usar *Update branch* o *Commit suggestion* en GitHub solo justo antes de mergear; si hace falta actualizar la rama contra la principal y seguir iterando, pedírselo al agente en un comentario del PR (los commits empujados a mano sobre `ak/issue-<id>` hacen fallar el siguiente `push` con `non_fast_forward` → `blocked`/`push_failed`).
- **Destrabe y cancelación:**
  - Si el PR se cerró sin mergear (`blocked`/`pr_closed`), reabrirlo y mergearlo en GitHub cierra el issue en `done` automáticamente sin despertar al agente; para que el agente siga trabajando (tanto tras `pr_closed` como tras agotar las vueltas de revisión en `blocked`/`pr_review_limit`), usar `akctl issue reopen <id> [--comment "..."]`, que reinicia el contador de vueltas de revisión a 0.
  - Un `blocked`/`push_failed` por `non_fast_forward` **no** se destraba con `reopen` (el espejo local excluye `refs/heads/ak/*` del `fetch`, así que el `push` siguiente vuelve a fallar): hay que mergear o cerrar ese PR en GitHub, o quitar del remoto los commits empujados a mano.
  - Para cancelar una espera en `awaiting_pr`, cerrar el PR en GitHub (el issue pasa a `blocked`/`pr_closed`).

Cada corrida trabaja en `AK_WORKSPACES_DIR/<run_id>/` con un `HOME` vacío propio (`.home/`); su spool (`input/` con prompt y settings, `stream.jsonl`, `usage.json`) vive aparte, en `AK_WORKSPACES_DIR/.spool/<run_id>/` (0700), y es local a ese host. Qué matar de cada corrida (grupo de procesos o contenedor) se guarda en `runs`, no en el spool. Si el ledger falla o el worker muere, el asiento se reconstruye desde el spool y los procesos o contenedores huérfanos se eliminan (ADR-0018, ADR-0019).

### Decoradores del puerto de ejecución (E4-S3, ADR-0030)

Cada corrida pasa por una pila fija sobre el perfil (`ak_drivers::ExecutionStack`): medición (`MeteringDecorator`, asiento siempre, también si el driver entra en pánico) → telemetría (span `run`, log del resultado, `cache_hit_ratio{role}`) → guarda de presupuesto (`BudgetGuardDecorator`) → reintento (`RetryDecorator`) → redacción → perfil. El worker solo acepta un `MeteredRun`, que solo produce la medición: una corrida sin medición no compila. Presupuesto: trait `BudgetGate` (hoy `Unlimited`; E5-S2 lo implementa y lo inyecta con `Worker::set_budget_gate`); si el turno que cierra agota lo que quedaba, la corrida termina `aborted_budget` con handoff, el job `cancelled` y el issue `paused`. Un 529 (`overloaded`) o `server_error` a mitad de corrida no se reintenta adentro: la corrida cierra con handoff y plan de reintento (`runs.handoff`), el job vuelve a la cola y el wake siguiente usa el `fallback_profile` del rol si lo declara (`runs.profile` guarda el perfil de cada corrida). `just test` corre además los `compile_fail` (`cargo test --doc -p ak-drivers`) y la prueba de mutación (`cargo test -p ak-worker --features mutation-testing --test mutation`).

### Sandbox Docker (E3-S1, ADR-0019)

Con `AK_SANDBOX=docker` cada corrida es un contenedor `ak-run-<run_id>` de la imagen de E0-S6, como usuario `agent` (uid 10001), con `--cpus`, `--memory` (sin swap), `--pids-limit`, `--cap-drop ALL`, `no-new-privileges` y sin red (`--network none`) o en una red interna cuya única salida es un proxy con lista blanca. Solo el `cwd` de la corrida (en `/workspace`) y su `input/` (en `/ak`, de solo lectura) están montados; el spool y el `HOME` del worker quedan fuera. `AK_CLAUDE_BIN` es la ruta dentro de la imagen (`/usr/local/bin/claude`). El tope de tiempo y la cancelación hacen `docker kill`; un OOM termina la corrida `failed` con motivo `oom` (`runs.driver_outcome`). El reconciliador elimina los contenedores propios (etiqueta `ak.owner`) sin corrida viva.

- `just sandbox-test-image`: imagen de test `ak-sandbox-test:dev` (la base más el `claude` FALSO en `/opt/fake-claude`). Solo construye la imagen base si no existe; después de cualquier cambio en `infra/sandbox/Dockerfile`, reconstruí primero la base con `just sandbox-build` antes de correr `just test-sandbox`.
- `just demo-docker`: el demo con cada corrida en su contenedor (claude FALSO, sin red).
- `just test-sandbox`: tests con Docker real (contenedor, OOM, timeout, red, proxy, reconciliador con 5 workers muertos).
- `just sandbox-net [up|down] [red]`: red interna `ak-sandbox` y proxy `ak-sandbox-egress` (tinyproxy, `infra/egress/allowlist`). Usarla con `AK_SANDBOX_NETWORK=ak-sandbox AK_SANDBOX_PROXY=http://ak-sandbox-egress:3128`.

## Adaptador de Slack (E7-S1, E7-S3, ADR-0027)

`ak-slack` (crate `crates/channels-slack`) conecta por Socket Mode, así que no hay ninguna URL pública que exponer. Habla con AgentKernel solo por la API (`AK_API_URL` + una key `read,operate`; al arrancar pregunta sus scopes con `GET /v1/whoami` y no arranca si la key tiene `approve`). Manda al canal en el momento los incidentes, las aprobaciones y los breakers; las actualizaciones de un issue que ya tiene hilo van a ese hilo; el resto sale en un digest por ventana. Cada `approval.requested` sale como tarjeta (E7-S2, ADR-0047) con Aprobar, Rechazar y Pedir cambios; una destrucción de datos pide tipear el recurso en un modal. El adaptador decide con la key `approve` PERSONAL del aprobador que nombra `approvers.toml` (`key_env`), nunca con la suya; quien no está en la lista recibe un efímero y su intento queda auditado en la base. La tarjeta pasa a su estado final al decidir o vencer. Los tests usan un Slack falso local: nunca se conectan a Slack real. Desde E7-S5, el ruteo, el digest, las plantillas y el saneado están en `crates/notify` (`ak-notify`). Los cambios de estado de cada agente (`agent.state_changed`) salen en el momento si pasa a `waiting`, `done` o `failed`, y al digest si pasa a `queued` o `working`. Las fallas repetidas de un rol con la misma clase van al digest como contador. Los checkpoints editan el mensaje de estado (`chat.update`). El server avisa `run.stalled` y `worker.missing`/`worker.back` (variables `AK_RUN_STALL_SECS`, `AK_WORKER_STALE_SECS` y `AK_LIVENESS_INTERVAL_SECS`).

Comandos y texto libre (E7-S4, ADR-0060): `/ak status`, `/ak budget`, `/ak pause rol:<rol>|issue:<id>`, `/ak resume …` y `/ak breaker reset …` responden con un efímero, sin despertar a ningún modelo. Qué puede usar cada persona lo dice `commands` en su entrada de `approvers.toml`. Pausar, reanudar y resetear van con su key personal (`key_env`), que entonces necesita `operate`. `status` y `budget` van con la key del adaptador. El texto libre de alguien con `comment`, escrito en el hilo de un issue, llega al agente como `comment.human` (dato cercado en L2). Sin mención espera la ventana del rol. Con una mención directa al bot (`@app`) despierta ya. Fuera de un hilo asociado, se ignora y queda en el log.

Variables: `AK_SLACK_APP_TOKEN` (`xapp-…`), `AK_SLACK_BOT_TOKEN` (`xoxb-…`), `AK_API_KEY` (`ak_…`), `AK_SLACK_CHANNEL` (id `C…`) y `AK_API_URL` son obligatorias; si falta una, no arranca. Opcionales: `AK_SLACK_APPROVERS_FILE` (`policies/approvers.toml`; sin el archivo nadie aprueba desde Slack; formato en `policies/approvers.toml.example`), `AK_APPROVER_KEY_<NOMBRE>` o `AK_APPROVER_KEY_<NOMBRE>_FILE` (la key `approve` de cada aprobador con `key_env`; si falta, no arranca), `AK_SLACK_POLL_MS` (1000), `AK_SLACK_DIGEST_SECS` (3600), `AK_SLACK_CURSOR_FILE` (sin él arranca desde el último evento) y `AK_SLACK_API_URL` (para apuntar a un falso local).

```bash
key=$(AK_ADMIN_DATABASE_URL=postgres://agentkernel_admin:agentkernel_admin@127.0.0.1:5433/agentkernel \
  target/debug/akctl key create --owner canal-slack --scopes read,operate --label slack)
AK_SLACK_APP_TOKEN=xapp-… AK_SLACK_BOT_TOKEN=xoxb-… AK_SLACK_CHANNEL=C0123 \
AK_API_URL=http://127.0.0.1:8080 AK_API_KEY="$key" AK_SLACK_CURSOR_FILE=.ak-slack-cursor \
  cargo run -p ak-channels-slack --bin ak-slack
```

Para usarlo con un Slack real (pendiente de revisión humana; nunca se probó contra Slack):

1. Crear una app de Slack y activar **Socket Mode**.
2. Generar un token de app (`xapp-…`) con el scope `connections:write`.
3. Darle al bot el scope `chat:write` (los efímeros también usan `chat:write`), instalar la app en el workspace y copiar el token del bot (`xoxb-…`).
4. Activar **Interactivity & Shortcuts**. Con Socket Mode no hace falta Request URL.
   Para E7-S4: crear el comando de barra `/ak` y suscribir el bot a `message.channels` (Event Subscriptions, con el scope `channels:history`). Con Socket Mode no hace falta Request URL.
5. Invitar el bot al canal (`/invite @app`) y tomar el id del canal (`C…`).
6. Crear `policies/approvers.toml` por PR revisado, con `[[approvers]] slack_team_id`, `slack_user_id` y `human`.
7. Crear la key con `akctl key create --scopes read,operate` (rol administrativo, `AK_ADMIN_DATABASE_URL`). Nunca `approve`.
8. Agregar el canal a la allowlist del tenant con el rol administrativo (sin esto, los hilos no se pueden asociar: la API responde 422): `INSERT INTO channel_allowlist (tenant_id, channel, conversation) VALUES ('<tenant>', 'slack', 'C0123');` como `agentkernel_admin`.

## Avisos por Telegram (E7-S6, ADR-0033 §3, ADR-0061)

`ak-telegram` (crate `crates/channels-telegram`) manda al teléfono los mismos avisos que Slack, con el mismo notificador (`ak-notify`): mismo ruteo, misma fatiga y mismo saneado. Solo avisa: no lee lo que se le escribe al bot (no usa `getUpdates`), así que por Telegram no se aprueba ni se ordena nada. Habla con AgentKernel solo por la API, con una key `read` (su cliente no tiene ningún método de escritura). Lo que va en tiempo real sale a cada chat de la allowlist como texto plano, sin `parse_mode` y sin vista previa de enlaces. Lo de baja prioridad sale en un digest por ventana, porque Telegram no tiene hilos. Los checkpoints editan cada copia del mensaje de estado. Ante un 429 espera el `retry_after` y reintenta. Si un chat falla de forma transitoria, el reintento no les repite el aviso a los que ya lo recibieron. Los tests usan un Telegram falso local: nunca se conectan a Telegram real.

Variables: `AK_TELEGRAM_BOT_TOKEN` (`<id>:<secreto>` de @BotFather), `AK_TELEGRAM_CHAT_IDS` (ids numéricos separados por comas, de 1 a 20; los grupos son negativos; no acepta `@usuario`), `AK_API_KEY` (`ak_…`, solo `read`: al arrancar pregunta sus scopes con `GET /v1/whoami` y no arranca con `operate` ni `approve`) y `AK_API_URL` son obligatorias; si falta una, no arranca. Opcionales: `AK_TELEGRAM_POLL_MS` (1000, máximo 4000), `AK_TELEGRAM_DIGEST_SECS` (3600), `AK_TELEGRAM_CURSOR_FILE` (sin él arranca desde el último evento) y `AK_TELEGRAM_API_URL` (`https://api.telegram.org`; `http://` solo hacia loopback, para un falso local). El token va en la ruta de cada URL de la Bot API: ninguna URL de Telegram se registra en los logs.

```bash
key=$(AK_ADMIN_DATABASE_URL=postgres://agentkernel_admin:agentkernel_admin@127.0.0.1:5433/agentkernel \
  target/debug/akctl key create --owner canal-telegram --scopes read --label telegram)
AK_TELEGRAM_BOT_TOKEN=… AK_TELEGRAM_CHAT_IDS=123456789 \
AK_API_URL=http://127.0.0.1:8080 AK_API_KEY="$key" AK_TELEGRAM_CURSOR_FILE=.ak-telegram-cursor \
  cargo run -p ak-channels-telegram --bin ak-telegram
```

Para usarlo con un Telegram real (pendiente de revisión humana; nunca se probó contra Telegram):

1. Crear el bot con @BotFather (`/newbot`) y guardar el token. No va en ningún archivo del repo.
2. Escribirle al bot desde cada teléfono o grupo que deba recibir avisos. Sacar el id de cada chat (por ejemplo, con `https://api.telegram.org/bot<token>/getUpdates` abierto a mano una vez; el adaptador nunca lo llama).
3. Crear la key con `akctl key create --scopes read` (rol administrativo). Nunca `operate` ni `approve`.
4. Arrancar `ak-telegram` con las variables de arriba.
## Compilador de contexto (E10-S1, ADR-0025)
`crates/context` (`ak-context`) arma el prompt en tres capas: L0 (rol: identidad, reglas, herramientas, charter), L1 (proyecto) y L2 (tarea, intento, eventos cubiertos). No llama a ningún modelo. L0 depende solo del rol: el worker la compila al cargar cada rol, registra su SHA-256 en `runs.l0_hash` (de escritura única) y rechaza la corrida si una compilación posterior no da los mismos bytes. Cada capa tiene un presupuesto de tokens en `[context.budgets]` del rol (por defecto 4000, 11000 y 24000; `l0 + l1 ≤ 15000`). Los tokens se estiman con una heurística, sin API (margen en el ADR). Lo que no entra se recorta u omite por prioridad. En el spool quedan `input/l0_l1.txt` (system prompt, montado en el sandbox), `l2.txt` (lo que va por stdin) y `context.json` (tokens y secciones recortadas, sin contenido). Formato del rol: `roles/demo.toml.example`.

Diagnóstico de cache (E10-S4, ADR-0064): cada corrida guarda su prefijo (system prompt) en `context_prefixes`, deduplicado por hash, y su hash en `runs.prefix_hash`. `GET /v1/runs/{id}/cache` y `akctl cache <run_id>` comparan con la corrida anterior del mismo rol y dicen por qué no pegó el cache: L0 cambiado o con deriva (offset del primer byte distinto y sección), prefijo distinto (L1), rol frío, TTL vencido, otro perfil o sesión nueva, con el ratio del ledger. Con `[context] cache_hit_threshold_pct = <0..100>` en el rol, 3 corridas medidas seguidas bajo el umbral emiten `cache.degraded` (uno por racha; va al digest del canal).

### Correr el worker con la CLI real (primera corrida el 2026-12-18; ver `docs/evals/primera-corrida.md`)

Gasta la suscripción del usuario. Pasos, en orden:

1. Un rol real revisado por un humano en `roles/<rol>.toml` (copiar `roles/demo.toml.example`; invariante 7, CODEOWNERS). Sin roles el worker no arranca.
2. Token de la suscripción: correr una vez `claude setup-token` y guardarlo en `~/.config/agentkernel/claude.env` (fuera del repo, permisos `0600`, con una sola línea `CLAUDE_TOKEN=<token>`; asegurarse de pegarlo en una sola línea porque la terminal puede partirlo en dos al copiarlo). Como alternativa, se puede guardar en el llavero de macOS con el nombre de servicio `ak-claude-token`. **Es una credencial (invariante 5): nunca en argv, logs, issues ni commits.** El worker no usa el `HOME` del usuario: cada corrida tiene uno vacío, y quien opera sigue declarando `AK_AGENT_ENV=CLAUDE_CODE_OAUTH_TOKEN` igual que antes, pero el token ya no llega a la CLI como variable de entorno: el arnés lo extrae antes de filtrar el entorno y lo entrega por un `socketpair` Unix en el descriptor 3 (`CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR=3`, ADR-0078), que la CLI lee, cierra y borra de su entorno al arrancar. Para arrancar, el worker exige además dos condiciones sobre `CLAUDE_CODE_OAUTH_TOKEN` si está presente (si no, falla cerrado sin imprimir el valor ni su largo): que sea redactable (al menos 8 bytes, sin comillas dobles, barra invertida ni caracteres de control) y que no supere los 4096 bytes. Con `AK_SANDBOX=host` y `CLAUDE_CODE_OAUTH_TOKEN` definido hace falta `/usr/bin/perl` en el host (la sonda de arranque `auth status` y cada corrida pasan por el trampolín Perl que arma el `socketpair`); si falta, el arranque falla en la sonda con error de lanzamiento (`No such file or directory`) y cualquier corrida falla con `spawn_failed`. Al arrancar, el worker corre `claude auth status --json` entregando el token por el descriptor 3 con un `HOME` aislado y exige `authMethod` `oauth_token` (o `claude.ai`); si no, aborta.
3. Tabla de precios aprobada (`policies/prices.toml`, aprobada en D3 el 2026-10-16) y sin cambios sin commitear, para que `AK_PRICE_VERSION` coincida con la tabla usada.
4. Reconstruir y verificar la imagen del sandbox (`just sandbox-build` y `just sandbox-verify`, que instala `/usr/local/bin/claude` en modo `0711 root:root` para impedir lecturas de `/proc/<pid>/{mem,environ,fd}`, ADR-0078 §1b), levantar la red (`just sandbox-net up`) y comprobar los requisitos previos (`just preflight-real-run`, que debe salir con 0, con `AK_OPERATOR_DATABASE_URL` definida para `ak-server`, `akctl` y el chequeo). Al arrancar el worker en Docker con la imagen real y `AK_ENV=dev`, **no** debe aparecer el aviso de arranque indicando que la memoria de la CLI es legible (en `AK_ENV=prod` y `AK_ENV=staging` esa condición impide el arranque).
5. Lanzar con un tope bajo, la base migrada (`just migrate`, sin `AK_ADMIN_DATABASE_URL` ni `AK_OPERATOR_DATABASE_URL` en el entorno: `ak-worker` aborta si ve cualquiera de las dos, así que lanzalo con `env -u AK_OPERATOR_DATABASE_URL`) y la ruta explícita del binario fijado en `infra/versions.toml`:

```bash
# El token se carga desde el archivo fuera del repo, sin escribirlo en argv ni en el historial.
export CLAUDE_CODE_OAUTH_TOKEN="$(sed -n 's/^CLAUDE_TOKEN=//p' "$HOME/.config/agentkernel/claude.env")"
# Alternativa con el llavero de macOS:
# export CLAUDE_CODE_OAUTH_TOKEN="$(security find-generic-password -s ak-claude-token -w)"
AK_APP_DATABASE_URL=postgres://agentkernel_app:agentkernel_app@127.0.0.1:5433/agentkernel \
AK_ENV=dev \
AK_SANDBOX=docker AK_SANDBOX_NETWORK=ak-sandbox AK_SANDBOX_PROXY=http://ak-sandbox-egress:3128 \
AK_CLAUDE_BIN=/usr/local/bin/claude \
AK_AGENT_ENV=CLAUDE_CODE_OAUTH_TOKEN \
AK_WORKER_ID=worker-local \
AK_ROLES_DIR=roles \
AK_PRICE_VERSION="$(git log -1 --format=%h -- policies/prices.toml)" \
AK_MAX_RUNS_PER_DAY=1 \
AK_WORKSPACES_DIR="$HOME/ak-workspaces" \
  target/debug/ak-worker --until-idle
```

En modo docker el token no aparece en argv ni en archivos (viaja al relay del contenedor solo por nombre con `-e AK_RELAY_OAUTH_TOKEN`, y el relay lo entrega a la CLI por el descriptor 3 y borra la variable antes de bajar a `agent`), pero `AK_RELAY_OAUTH_TOKEN` sí aparece en `docker inspect` mientras el contenedor existe (ADR-0019, ADR-0078). Con `AK_SANDBOX=host` el directorio y el `HOME` de la corrida no son una frontera de seguridad. Los verificadores corren en el mismo sandbox que la corrida con menos privilegios y sin las credenciales del agente (E8-S1, ADR-0042). En docker, `settings.json` lleva el hook de RTK para Bash (E3-S3, ADR-0029: reescribe los comandos y rechaza `HOME=`, `XDG_*`, `RTK_*` y `env -i`), la guarda de lecturas para `Read` (E3-S6, ADR-0046) y el PEP para todas las herramientas (`*`, `/usr/local/bin/ak-pep`, E6-S5, ADR-0045, con `AK_POLICIES_DIR` y `AK_ENV`); al terminar la corrida `rtk gain` va a la traza y a `ledger_entries.rtk_bytes_saved`. En host no hay hooks (`settings.json` vacío) y el arranque lo avisa. La traza de cada corrida (redactada, con topes) se pide con `GET /v1/runs/{id}/trace`.

Lo observado el 2026-12-18 está en `docs/evals/primera-corrida.md`; quedan sin medir los subagentes (H28) y el ahorro de RTK. Qué revisar en una corrida real:

- Modelo auxiliar que usa la CLI fijada (H2).
- Tokens del prefijo del primer turno (≤ 15.000).
- `cache_read > 0` en la segunda corrida del mismo rol (H20).
- Si `--setting-sources=` vacío funciona sin cargar configuración del usuario.
- Si los subagentes heredan `--tools` (H28).
- Ahorro de RTK (`rtk_bytes_saved` en el ledger y la traza).
- Cualquier diferencia de comportamiento o formato respecto al `claude` falso.
