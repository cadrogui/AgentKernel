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

Primer uso de un clon (requiere Docker en marcha): `just install-hooks`, luego `just lint`, `just test` y `just lint-arch`. `just dev` levanta Postgres, server y worker; `curl localhost:8080/health` responde 200 y `curl localhost:8080/metrics` expone las métricas base (E0-S4, `crates/telemetry`). Para exportar trazas, definir `OTEL_EXPORTER_OTLP_ENDPOINT` apuntando a un collector OTLP/HTTP.
