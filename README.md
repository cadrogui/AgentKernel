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

E1-S1, E2-S3 y E2-S5: event log append-only con idempotencia y repositorios de issues, jobs y runs en `ak-store`; cola con leases, heartbeat, reaper y planificación por `issue_is_actionable` en `ak-scheduler`.

Primer uso de un clon (requiere Docker en marcha): `just install-hooks`, luego `just lint`, `just test` y `just lint-arch`. `just dev` levanta Postgres y server, y el worker solo si `AK_CLAUDE_BIN` está definido; `curl localhost:8080/health` responde 200 y `curl localhost:8080/metrics` expone las métricas base (E0-S4, `crates/telemetry`). Para exportar trazas, definir `OTEL_EXPORTER_OTLP_ENDPOINT` apuntando a un collector OTLP/HTTP.

## Esqueleto de punta a punta (ADR-0018)

`just demo` levanta la base, migra, crea un issue con `akctl`, corre `ak-worker --until-idle` con el `claude` **falso** (`crates/drivers/tests/fixtures/fake-claude`, rol fixture de `crates/ak-worker/tests/fixtures/roles/`) y muestra `akctl status`: el issue queda `done`, la corrida `finished` y el ledger con sus asientos. No llama a ningún modelo.

`akctl` (usuario de la aplicación, `AK_APP_DATABASE_URL`):

```text
akctl issue create --role <rol> --title <título> --body <cuerpo> [--verify-cmd <cmd>] [--max-attempts <n>]
akctl status [--json]
```

Variables del worker: `AK_CLAUDE_BIN` (obligatoria, sin default), `AK_ROLES_DIR` (obligatoria; carga `*.toml`), `AK_PRICE_VERSION` (obligatoria; `git_sha` de la tabla), `AK_PRICES_FILE` (`policies/prices.toml`), `AK_WORKSPACES_DIR` (temporal del sistema), `AK_MAX_RUNS_PER_DAY` (5), `AK_RUN_TIMEOUT_SECS` (1800, si el rol no fija `run_timeout_secs`), `AK_VERIFY_TIMEOUT_SECS` (300), `AK_LEASE_TTL_SECS` (60), `AK_LEASE_GRACE_SECS` (10), `AK_POLL_INTERVAL_MS` (1000), `AK_AGENT_ENV` (nombres que pasan al agente además de `PATH` y `HOME`), `AK_WORKER_ID`, `AK_TENANT_ID`.

### Correr el worker con la CLI real (no se ejecutó nunca; leer antes)

Gasta la suscripción del usuario. Pasos, en orden:

1. Un rol real revisado por un humano en `roles/<rol>.toml` (copiar `roles/demo.toml.example`; invariante 7, CODEOWNERS). Sin roles el worker no arranca.
2. Login de la suscripción en la máquina del worker: `claude auth status --json` debe decir `loggedIn: true` y `authMethod: "claude.ai"` (el worker lo verifica al arrancar y aborta si no).
3. Tabla de precios revisada (`policies/prices.toml` sigue en borrador).
4. Lanzar con un tope bajo y la ruta explícita del binario fijado en `infra/versions.toml`:

```bash
AK_CLAUDE_BIN=/opt/homebrew/bin/claude \
AK_ROLES_DIR=roles \
AK_PRICE_VERSION="$(git log -1 --format=%h -- policies/prices.toml)" \
AK_MAX_RUNS_PER_DAY=1 \
AK_WORKSPACES_DIR="$HOME/ak-workspaces" \
  target/debug/ak-worker --until-idle
```

Riesgos conocidos hasta E3 (sandbox): la CLI corre con el `HOME` del worker (ve sus skills y plugins) y el directorio de la corrida no es una frontera de seguridad; no hay hooks de RTK ni del PEP (`settings.json` vacío).
