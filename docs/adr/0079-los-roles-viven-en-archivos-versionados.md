# ADR-0079 · Los roles viven en archivos versionados

Estado: aceptada (ratificada el 2026-12-19) · Fecha: 2026-12-27 · Decisión: D6 (`docs/status/revision-humana.md:50,273-279`, RH-30 en `docs/status/revision-humana.md:216`) · Relacionado con: `CLAUDE.md:19,22` (invariantes 4 y 7), ADR-0025 (`docs/adr/0025-compilador-de-contexto-por-capas.md`)

## Contexto

Los roles de los agentes (`charter`, herramientas permitidas, presupuestos de contexto, perfiles de modelo, `max_turns`, verificadores y skills) se definieron desde E4-S1 como archivos TOML bajo `roles/*.toml` (`roles/README.md:1-3`). Al revisar los borradores de roles reales (D6), surgió la pregunta de si esa parametrización debería vivir en la base de datos —administrada por mantenedores— en lugar de en archivos del repositorio, y qué justificaba mantenerlos en `roles/*.toml`.

Existen tres restricciones de diseño que condicionan dónde viven los roles:

1. **Revisión humana obligatoria (invariante 7, `CLAUDE.md:22`):** cambiar un rol (sus herramientas, su charter, sus verificadores o sus credenciales) cambia qué puede hacer un agente autónomo; por eso entra solo por PR revisado por un humano.
2. **Estabilidad de la capa L0 del prompt (invariante 4, `CLAUDE.md:19`, ADR-0025):** la capa L0 debe ser idéntica byte a byte para todos los agentes de un rol para maximizar el cache de prefijos. El worker fija L0 al arrancar (`pin_l0`), registra `runs.l0_hash` y falla una corrida ante cualquier deriva (`L0Drift`).
3. **Costo operativo frente a la escala actual:** hoy hay un único mantenedor. Mover los roles a tablas de Postgres exigiría diseñar, implementar y auditar un flujo propio de propuesta, revisión humana, publicación versionada, permisos de base de datos y vuelta atrás —capacidades que el repositorio ya provee sin código adicional.

## Decisión

Los roles **permanecen en archivos TOML versionados bajo `roles/*.toml`**, cargados por el worker desde `AK_ROLES_DIR` (solo `*.toml`; los borradores `*.toml.example` no se cargan). Decisión ratificada el **2026-12-19** por delegación de Mikel (`docs/status/revision-humana.md:50,278`).

Roles reales aprobados en `main` bajo este esquema:

- `roles/dev.toml` — aprobado por Mikel el **2026-12-18** (RH-02, merge `47dade7`; `roles/dev.toml:1-3`).
- `roles/auditor.toml` — aprobado por Mikel el **2026-12-19** (M-03 / T-10b, actualizado en T-10d el 2026-12-20; `roles/auditor.toml:1-3`).

Cada cambio a un rol real entra por pull request protegido sobre `/roles/` (`.github/CODEOWNERS:7`).

## Consecuencias

- **Revisión, historial y rollback gratuitos:** git y `.github/CODEOWNERS:7` aplican el invariante 7 sobre `/roles/`, dejan diff legible línea a línea del charter y los parámetros, conservan el historial completo y permiten revertir un cambio con `git revert`.
- **L0 determinista por despliegue:** el worker lee los archivos al arrancar y fija `l0_hash` en memoria sin competir con ediciones concurrentes en la base; `GET /v1/roles` lee el mismo directorio (`AK_ROLES_DIR`).
- **Sin recarga en caliente:** aplicar un cambio de rol requiere mergear el PR y reiniciar el worker (y el server si expone `GET /v1/roles`).
- **Menor superficie de código y permisos:** no se agrega una tabla mutable ni funciones privilegiadas adicionales en Postgres para administrar roles.

## Cuándo se retomaría mover los roles a la base

Esta decisión es reversible y se retoma cuando exista **más de un mantenedor** (o cuando la operación multi-equipo requiera editar roles sin ciclo de PR y despliegue). En ese momento se escribirá un ADR nuevo que reemplace este y defina:

1. El esquema versionado e inmutable por revisión de rol en Postgres, con control de permisos separado de `agentkernel_app`.
2. El flujo de aprobación humana y auditoría equivalente al PR protegido del invariante 7.
3. La semántica de publicación y transición de `l0_hash` en workers activos sin romper el invariante 4 ni invalidar el cache en mitad de una ventana.
