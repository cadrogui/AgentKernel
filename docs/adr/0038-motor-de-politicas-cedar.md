# ADR-0038 · Motor de políticas con Cedar (PDP)

Estado: propuesta · Fecha: 2026-10-10 · Historia: E6-S2

Nota de numeración: el coordinador asignó ADR-0033, pero ese número ya lo usa la cuota proactiva en `main`. Se tomó el siguiente libre.

## Contexto
E6-S1 clasifica cada acción en R0–R3 (ADR-0022, `ak-policy`). Falta decidir, de forma declarativa, versionada y testeable, quién puede hacer qué, en qué entorno y con qué aprobación (ADR-0007, invariantes 6 y 7). El PEP del sandbox necesita además una respuesta local, sin red y en menos de 100 ms (`akctl policy check`, criterio de E9-S2).

## Decisión
- **Crate oficial `cedar-policy` 4.13** (`default-features = false`) dentro de `ak-policy`. Compila en ~30 s la primera vez y cargar schema más políticas, validar y decidir toma unos pocos ms en debug. No hizo falta un motor propio.
- **Modelo**: `principal = AgentKernel::Role::"<rol>"`, `action = AgentKernel::Action::"execute"`, `resource = AgentKernel::Resource::"<env>/<tool>"` con atributos `tool` y `env: Env`, y `context = {risk: Long (0..3), reason, tenant, approval_id?}`. Schema en `policies/agentkernel.cedarschema`; cada `policies/*.cedar` se valida en **modo estricto** al cargar.
- **Tres salidas sobre un motor binario**: Cedar solo dice permit/forbid. Las anotaciones completan la decisión:
  - `@id("...")` es obligatoria en toda política; el id final es `<archivo>/<id>` y aparece en la decisión;
  - `@reason("...")` en un `forbid` es el motivo del deny; si es `approval_required`, el veredicto es `approval_required` (deny con ese motivo);
  - `@verifiers("a,b")` en un `permit` son las obligaciones del allow (`canary`).
  Un deny sin forbid que lo explique lleva el motivo `no_permit`.
- **Fallar cerrado**: Cedar ignora una política cuya evaluación falla; si fuera un `forbid`, eso abriría la puerta. Cualquier error de evaluación es `deny` con motivo `policy_error`. Si cargar falla (sintaxis, schema, `@id` faltante o repetido, templates, ningún `.cedar`, `risk.toml` inválido), `ak-server` no arranca y `akctl policy check` sale con 2, nunca con allow.
- **Política base** (`policies/base.cedar`, borrador pendiente de revisión humana): R0/R1 allow; R2 fuera de prod para `dev`, `sre`, `security` y `demo`; R2 en prod solo `sre`, con `verifiers=[canary]`; R3 sin `approval_id` → `approval_required`; R3 con `approval_id` → allow. Atar la aprobación al hash del artefacto y su vencimiento es de la saga (E6-S3); el PDP solo mira si hay aprobación.
- **Fixtures** en `policies/tests/*.toml`, que corren en CI (`crates/policy/tests/pdp.rs`). Cada caso fija el riesgo con un comando (lo clasifica E6-S1) o con `risk`/`reason` directos. Los comandos solo se clasifican (L-078).
- **`akctl policy check`**: `--tool`, `--input` (objeto JSON), `--role` o `AK_ROLE` (obligatorio), `--env` o `AK_ENV` (`dev`), `--tenant` o `AK_TENANT_ID`, `--approval-id`, `--policies` o `AK_POLICIES_DIR` (`policies`). Las herramientas se clasifican así: `Bash` por su `command`; `Read`/`Glob`/`Grep`/`LS` son R0; `Edit`/`MultiEdit`/`Write`/`NotebookEdit` son R1; el resto es R2 `unknown`. Sale con 0 en allow, 4 en deny y 8 en `approval_required`. `--json` da la decisión, el riesgo, las políticas y `policy_digest`.
- **Versión cargada**: al arrancar, `ak-server` inserta en `policy_versions` el `git_sha` (de `AK_POLICIES_GIT_SHA` o `git rev-parse HEAD` del directorio; si no hay git, `unknown`), el `digest` sha256 de schema, `risk.toml` y `*.cedar` (distingue cambios sin commit) y los ids. La tabla es append-only: la app solo tiene `SELECT, INSERT`, un trigger rechaza UPDATE, DELETE y TRUNCATE (también al dueño) y fija `loaded_at = now()` en el INSERT (L-067).
- **`policy.decided`**: `ak_store::policies::record_decision` lo agrega al log (`internal`) con el payload que arma quien decide. En la tabla de ruteo es `ignore`. El PEP en línea que lo emite por cada tool call llega con E3 y E6-S3: `akctl` no tiene red y no escribe en la base.

## Consecuencias
- Cambiar quién puede hacer qué es editar `.cedar` por PR con CODEOWNERS (`/policies/`), y el schema estricto rechaza errores de tipeo al arrancar.
- El PEP del sandbox necesita el directorio `policies/` y `AK_ROLE`/`AK_ENV` en su entorno (E3).
- Los roles con permiso de R2 en prod están escritos en la política. Si crecen, conviene pasar a grupos de entidades (`Role in RoleGroup`) en vez de listas.
- `approval_id` no se verifica todavía contra la base: hasta E6-S3 un agente podría inventarlo. Por eso el PEP en línea no se habilita antes de la saga. (ADR-0045: el PEP del sandbox se habilitó sin pasar nunca `approval_id`, así que R3 siempre pide aprobación hasta la saga.)

## Correcciones de QA (fix, 2026-10-10)
- D1/D2: las tools de archivo se clasifican por la ruta, resuelta contra el cwd del agente (`--cwd`, por defecto el del proceso), en `ak-policy/src/tools.rs`. Escribir fuera del cwd (también con `..` o `~`) o en `.git/`, `.github/`, `.claude/`, `policies/`, `.config/`, `/etc/` o un archivo de inicio de shell es R2 `unknown`. Credenciales (`.ssh/`, `.aws/`, `.kube/`, `.gnupg/`, `*.pem`/`*.key`, `.env*`, `credentials`, `shadow`…), workflows de CI y hooks de git son R3 `secrets`. Las lecturas de esas rutas de credenciales (`Read`, `Glob`, `LS`) y un `Grep` de patrones de credenciales (`AKIA`, `private key`, `password`, `token`…) fuera del cwd también son R3 `secrets`.
- D3: el entorno se normaliza (trim y minúsculas) contra `dev`, `staging` y `prod`; uno desconocido se trata como `prod`.
- D4: el nombre de la tool se normaliza sin distinguir mayúsculas (`bash` → `Bash`).
- D6: un `risk.toml` corrupto da `risk.toml no es válido (...)` en una sola línea.
- Re-QA: antes de clasificar, la ruta se resuelve con `realpath` (del archivo o de su directorio padre). Si existe pero no se puede resolver, por ejemplo un symlink roto, se trata como fuera del cwd. `/proc/*/{environ,cmdline,mem}`, `.npmrc`, `.pypirc`, `.netrc` y `.docker/` son secretos (R3). Escribir en `.git/config` es R3. Los patrones `BEGIN RSA|OPENSSH|EC` y `ghp_` en un `Grep` fuera del cwd son R3. El PDP ahora lee metadatos del filesystem además del directorio de políticas.
- **Deuda (D5)**: las tools MCP y cualquier tool que no esté en la lista son R2 `unknown` sin importar lo que hagan. Falta una lista de tools MCP destructivas, en `policies/`, que las suba a R3.

## Pendiente de revisión humana
`policies/agentkernel.cedarschema`, `policies/base.cedar` y `policies/tests/base.toml` (invariante 7).
