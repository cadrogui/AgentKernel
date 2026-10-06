# AgentKernel

Control plane para agentes de IA 100% autónomos que reciben objetivos medibles y deben cumplirlos, con el costo en tokens como función objetivo.

La idea en una línea: un sistema operativo con compilador JIT. El LLM es el intérprete lento para trabajo nuevo; todo lo recurrente se cristaliza en procedimientos deterministas, y la curva de tokens baja a medida que el sistema trabaja.

## Empezar

1. Leer `CLAUDE.md` (invariantes y reglas de trabajo) y `LEARNINGS.md`.
2. Leer `docs/ARCHITECTURE.md` para el mapa de componentes.
3. Tomar historias de `docs/BACKLOG.md` en el orden de `docs/ROADMAP.md`, empezando por E0-S1.

## Estructura

- `crates/`: todo el código Rust (plano de control y de ejecución).
- `python/`: solo el adaptador de Teams y, si hace falta, el arnés del Agent SDK.
- `ui/`: dashboard en TypeScript (fase 3).
- `policies/`: Cedar, clases de riesgo, ruteo, precios.
- `roles/`: charter y configuración por rol.
- `infra/`: docker-compose, imagen del sandbox, versiones fijadas.
- `docs/`: arquitectura, backlog, roadmap, ADRs, referencias y evals.

## Estado

Scaffold inicial (2026-10-05). Repo git local, sin remoto. Sin código todavía; el backlog arranca en E0-S1.
