# AgentKernel

Control plane para agentes de IA 100% autónomos que reciben objetivos medibles y deben cumplirlos, con el costo en tokens como función objetivo.

La idea en una línea: un sistema operativo con compilador JIT. El LLM es el intérprete lento para trabajo nuevo; todo lo recurrente se cristaliza en procedimientos deterministas, y la curva de tokens baja a medida que el sistema trabaja.

## Empezar

1. Leer `CLAUDE.md` (invariantes y reglas de trabajo) y `LEARNINGS.md`.
2. Leer `docs/ARCHITECTURE.md` para el mapa de componentes.
3. Tomar historias de `docs/BACKLOG.md` en el orden de `docs/ROADMAP.md`, empezando por E0-S1.

## Estructura

- `crates/`: todo el código Rust (plano de control y de ejecución). Workspace Cargo con 23 crates (`ak-<nombre>`, incluido `ak-telemetry`); la mayoría todavía son esqueletos.
- `scripts/`: `lint-arch.sh` (guarda del invariante 1) y su prueba negativa; `sandbox-build.sh`, `sandbox-build-args.sh` y `sandbox-verify.sh` (imagen del sandbox).
- `.githooks/`: pre-commit con fmt y clippy (`just install-hooks`).
- `.github/`: CI (`workflows/ci.yml`) y `CODEOWNERS`.
- `python/`: solo el adaptador de Teams y, si hace falta, el arnés del Agent SDK.
- `ui/`: dashboard en TypeScript (fase 3).
- `policies/`: Cedar, clases de riesgo, ruteo, precios.
- `roles/`: charter y configuración por rol.
- `infra/`: `versions.toml` (versiones y sha256 fijados), `sandbox/` (Dockerfile de la imagen del sandbox, filtro de RTK para Terraform y fixture de prueba).
- `docs/`: arquitectura, backlog, roadmap, ADRs, referencias y evals.

## Estado

E0-S1, E0-S2, E0-S3 y E0-S6 hechas (2026-10-06): workspace, CI, `lint-arch` y CODEOWNERS; Postgres 16 (`infra/docker-compose.yml`, `migrations/`, `just dev`, `just migrate`, `/health`); dominio y máquinas de estado en `ak-domain`; imagen del sandbox (`just sandbox-build`, `just sandbox-verify`; requiere Docker y gitleaks). Repo git local, sin remoto.

E9-S1: API HTTP v1 con OpenAPI y API keys (ver abajo). E1-S1, E2-S3 y E2-S5: event log append-only con idempotencia y repositorios de issues, jobs y runs en `ak-store`; cola con leases, heartbeat, reaper y planificación por `issue_is_actionable` en `ak-scheduler`.

Primer uso de un clon (requiere Docker en marcha): `just install-hooks`, luego `just lint`, `just test` y `just lint-arch`. `just dev` levanta Postgres y server, y el worker solo si `AK_CLAUDE_BIN` está definido; `curl localhost:8080/health` responde 200 y `curl localhost:8080/metrics` expone las métricas base (E0-S4, `crates/telemetry`). Para exportar trazas, definir `OTEL_EXPORTER_OTLP_ENDPOINT` apuntando a un collector OTLP/HTTP.

## Esqueleto de punta a punta (ADR-0018)

`just demo` levanta la base, migra, crea un issue con `akctl`, corre `ak-worker --until-idle` con el `claude` **falso** (`crates/drivers/tests/fixtures/fake-claude`, rol fixture de `crates/ak-worker/tests/fixtures/roles/`) y muestra `akctl status`: el issue queda `done`, la corrida `finished` y el ledger con sus asientos. No llama a ningún modelo.

`akctl` (usuario de la aplicación, `AK_APP_DATABASE_URL`):

```text
akctl issue create --role <rol> --title <título> --body <cuerpo> [--verify-cmd <cmd>] [--max-attempts <n>]
akctl status [--json]
akctl budget [--json]
akctl budget set --scope <tenant|objective:<uuid>|role:<rol>|procedure:<nombre>> --period <day|month> \
                 --limit <tokens ponderados> --actor <humano> [--cost-limit <µUSD>] [--soft <pct>] [--hard <pct>]
akctl breaker reset (--issue <id> | --role <rol>) --actor <humano>
akctl key create --owner <humano> --scopes <read,operate,approve> [--label <texto>]
akctl key revoke <prefijo> --by <humano>
```

Presupuestos y breaker (E5-S2, E5-S3, ADR-0022): el scheduler no despacha un alcance (tenant, objetivo o rol) con el presupuesto del período agotado; el issue queda `paused` (`budget_hard`) y vuelve solo cuando el presupuesto alcanza. Avisos únicos por período: `budget.soft_threshold` (80%) y `budget.exhausted`. `akctl budget set` no usa la conexión de la aplicación (que no puede subir sus límites): exige `AK_OPERATOR_DATABASE_URL`, un usuario miembro de `agentkernel_operator` (en dev sirve la URL del dueño). El breaker pausa un issue tras 3 corridas sin progreso o 3 fallidas, y un rol ante un pico de tokens (> 3 × p95) o 5 fallos seguidos; solo un humano lo resetea, con `AK_OPERATOR_DATABASE_URL` (`breaker.reset` con el actor; la app no tiene permiso). Umbrales por rol en `[breaker]` del `roles/<rol>.toml` (`no_progress_runs`, `consecutive_failures`, `role_consecutive_failures`, `token_spike_factor`, `p95_window`, `p95_min_samples`; `0` desactiva). `akctl status` lista los roles en pausa (breaker o cuota de suscripción, persistidas).

## API HTTP v1 (E9-S1, ADR-0021)

`ak-server serve` monta la API en `/v1` (contrato: `docs/openapi.json`, también en `GET /openapi.json`). Auth con `Authorization: Bearer <key>`; la key la crea `akctl key create` y se muestra **una sola vez** (en la base queda solo su SHA-256). Scopes: `read` lee; `operate` crea issues y reabre los `blocked` (queda el `owner` de la key como humano en `issue.reopened`); `approve` decide aprobaciones R3 (hasta E6-S3 responde 501). `operate` y `approve` implican `read`. Sin key válida, 401; sin el scope, 403; recurso inexistente o de otro tenant, 404.

```bash
key=$(target/debug/akctl key create --owner yo@example.com --scopes read,operate | tail -1)
curl -s -H "Authorization: Bearer $key" localhost:8080/v1/issues?limit=10
curl -s -H "Authorization: Bearer $key" -H 'content-type: application/json' \
  -d '{"role":"dev","title":"Arreglar CI"}' localhost:8080/v1/issues
```

Recursos: `issues` (listar con `state`/`role`, ver, crear, `reopen`), `runs`, `ledger`, `events`, `roles` (los `*.toml` de `AK_ROLES_DIR`; sin la variable la lista es vacía) y `approvals/{id}/approve|reject`. Paginación: `limit` (1..200) y `cursor` = `next_cursor` de la página anterior. Tras cambiar `crates/api`, `just openapi` regenera `docs/openapi.json` (un test falla si quedó viejo).

Variables del worker: `AK_CLAUDE_BIN` (obligatoria, sin default), `AK_ROLES_DIR` (obligatoria; carga `*.toml`), `AK_PRICE_VERSION` (obligatoria; `git_sha` de la tabla), `AK_PRICES_FILE` (`policies/prices.toml`), `AK_WORKSPACES_DIR` (temporal del sistema), `AK_MAX_RUNS_PER_DAY` (5), `AK_RUN_TIMEOUT_SECS` (1800, si el rol no fija `run_timeout_secs`), `AK_VERIFY_TIMEOUT_SECS` (300), `AK_LEASE_TTL_SECS` (60), `AK_LEASE_GRACE_SECS` (10), `AK_POLL_INTERVAL_MS` (1000), `AK_LEDGER_RETRIES` (5) y `AK_LEDGER_RETRY_BASE_MS` (500), `AK_AGENT_ENV` (nombres que pasan al agente además de `PATH`), `AK_WORKER_ID` (fijarlo estable: al reiniciar, el worker reconoce y cierra sus corridas huérfanas), `AK_TENANT_ID`. `AK_CLAUDE_BIN` tiene que ser una ruta absoluta y `AK_MAX_RUNS_PER_DAY` va de 0 a 1000.

Cada corrida trabaja en `AK_WORKSPACES_DIR/<run_id>/` con un `HOME` vacío propio (`.home/`); su spool (`pgid`, `stream.jsonl`, `usage.json`) vive aparte, en `AK_WORKSPACES_DIR/.spool/<run_id>/` (0700), y es local a ese host. Si el ledger falla o el worker muere, el asiento se reconstruye desde el spool y los procesos huérfanos se matan al reiniciar (ADR-0018).

### Correr el worker con la CLI real (no se ejecutó nunca; leer antes)

Gasta la suscripción del usuario. Pasos, en orden:

1. Un rol real revisado por un humano en `roles/<rol>.toml` (copiar `roles/demo.toml.example`; invariante 7, CODEOWNERS). Sin roles el worker no arranca.
2. Token de la suscripción: correr una vez `claude setup-token` y guardar el token como secreto (gestor de secretos o un archivo `0600` fuera del repo). **Es una credencial (invariante 5): nunca en argv, logs, issues ni commits.** El worker no usa el `HOME` del usuario: cada corrida tiene uno vacío, así que el login llega solo por `CLAUDE_CODE_OAUTH_TOKEN` declarado en `AK_AGENT_ENV`. Al arrancar, el worker corre `claude auth status --json` con un `HOME` aislado y exige `authMethod` `oauth_token` (o `claude.ai`); si no, aborta.
3. Tabla de precios revisada (`policies/prices.toml` sigue en borrador).
4. Lanzar con un tope bajo y la ruta explícita del binario fijado en `infra/versions.toml`:

```bash
# El token se carga desde el gestor de secretos, sin escribirlo en la terminal ni en el historial.
export CLAUDE_CODE_OAUTH_TOKEN="$(security find-generic-password -s ak-claude-token -w)"
AK_CLAUDE_BIN=/opt/homebrew/bin/claude \
AK_AGENT_ENV=CLAUDE_CODE_OAUTH_TOKEN \
AK_WORKER_ID=worker-local \
AK_ROLES_DIR=roles \
AK_PRICE_VERSION="$(git log -1 --format=%h -- policies/prices.toml)" \
AK_MAX_RUNS_PER_DAY=1 \
AK_WORKSPACES_DIR="$HOME/ak-workspaces" \
  target/debug/ak-worker --until-idle
```

Riesgos conocidos hasta E3 (sandbox): el directorio y el `HOME` de la corrida no son una frontera de seguridad (el agente puede leer fuera de ellos), el verificador corre en el host y no hay hooks de RTK ni del PEP (`settings.json` vacío).
