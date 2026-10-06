# AgentKernel

Control plane para agentes de IA 100% autónomos que reciben objetivos medibles y deben cumplirlos, con el costo en tokens como función objetivo.

La idea en una línea: un sistema operativo con compilador JIT. El LLM es el intérprete lento para trabajo nuevo; todo lo recurrente se cristaliza en procedimientos deterministas, y la curva de tokens baja a medida que el sistema trabaja.

## Empezar

1. Leer `CLAUDE.md` (invariantes y reglas de trabajo) y `LEARNINGS.md`.
2. Leer `docs/ARCHITECTURE.md` para el mapa de componentes.
3. Tomar historias de `docs/BACKLOG.md` en el orden de `docs/ROADMAP.md`, empezando por E0-S1.

## Estructura

- `crates/`: todo el código Rust (plano de control y de ejecución). Workspace Cargo con 22 crates (`ak-<nombre>`); por ahora solo esqueletos.
- `scripts/`: `lint-arch.sh` (guarda del invariante 1) y su prueba negativa.
- `.githooks/`: pre-commit con fmt y clippy (`just install-hooks`).
- `.github/`: CI (`workflows/ci.yml`) y `CODEOWNERS`.
- `python/`: solo el adaptador de Teams y, si hace falta, el arnés del Agent SDK.
- `ui/`: dashboard en TypeScript (fase 3).
- `policies/`: Cedar, clases de riesgo, ruteo, precios.
- `roles/`: charter y configuración por rol.
- `infra/`: docker-compose, imagen del sandbox, versiones fijadas.
- `docs/`: arquitectura, backlog, roadmap, ADRs, referencias y evals.

## Estado

E0-S1 hecha (2026-10-05): workspace, `justfile`, CI, pre-commit, `lint-arch` y CODEOWNERS. Repo git local, sin remoto.
E0-S2 hecha (2026-10-05): Postgres 16 en `infra/docker-compose.yml`, migraciones en `migrations/`, `just dev`, `just migrate` y `/health`.

Primer uso de un clon (requiere Docker en marcha): `just install-hooks`, luego `just lint`, `just test` y `just lint-arch`. `just dev` levanta Postgres, server y worker; `curl localhost:8080/health` responde 200.
