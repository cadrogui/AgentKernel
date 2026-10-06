# ADR-0015 · Los tests de integración usan el Postgres de docker-compose con `#[sqlx::test]`

Estado: aceptada · Fecha: 2026-10-05

## Contexto
`BACKLOG.md` (E0-S2) pide `testcontainers` en el alcance y, en los criterios, que un test `#[sqlx::test]` use en CI un contenedor efímero. `#[sqlx::test]` no arranca contenedores: crea una base nueva por test en el servidor de `DATABASE_URL` y la borra al terminar (riesgo R4 en `docs/status/sprint-0.md`). `ARCHITECTURE.md §13` nombra `testcontainers` para integración.

## Decisión
- El servidor de tests es el Postgres 16 de `infra/docker-compose.yml`. `just test` y `just migrate` dependen de `just db-up` (`docker compose up -d --wait`).
- El aislamiento lo da `#[sqlx::test]`: una base por test, sin estado compartido.
- En CI se usa el mismo camino (`just test` en el runner): el contenedor nace con el runner y muere con él, así que es efímero. No hay service container ni `testcontainers`.
- No se usan las macros `query!` todavía, así que no hace falta `SQLX_OFFLINE` ni `.sqlx/`.

## Consecuencias
- Un solo lugar define versión y configuración de Postgres para dev, tests locales y CI.
- `cargo test` a secas, sin base levantada, falla en los tests de integración; la entrada es `just test`.
- Localmente los tests corren sobre el servidor de dev, pero en bases propias (`_sqlx_test_*`) que no tocan la base `agentkernel`.
- Se revisa si hace falta paralelismo entre ramas o servidores distintos por test (entonces, `testcontainers`).
