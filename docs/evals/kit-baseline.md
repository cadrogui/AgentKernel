# Guía del kit del baseline (Paperclip + RTK · E0-S5, RH-15)

Hoja de ruta para correr la semana del baseline con Paperclip sobre `evals/issues-limceron/` y calcular `evals/baseline/baseline.toml` y `docs/evals/baseline.md` de forma reproducible.

## 1. Seguridad, aislamiento y cuota (leer antes de empezar)

Paperclip en modo headless con `claude_local` requiere `dangerouslySkipPermissions: true`: el agente ejecuta comandos **sin pedir confirmación ni sandbox propio** durante varios días.

### Dónde correrlo y qué NO hacer

- **Corré Paperclip únicamente en una máquina virtual o contenedor dedicado**, nunca en tu máquina personal ni bajo tu usuario de uso diario.
- **Sin credenciales personales en ese entorno**: sin `~/.ssh`, sin llavero del SO (`Keychain`), sin `~/.netrc`, sin `~/.config/agentkernel/`, sin tokens de GitHub/forjas ni acceso a otros repositorios. Solo la credencial mínima de Claude necesaria para correr los casos.
- **Copia local del repositorio Limceron sin remoto con escritura**: cloná o copiá el árbol al commit base y eliminá el remoto (`git remote remove origin`) antes de arrancar Paperclip, para que ningún agente pueda hacer `git push` ni modificar el repositorio real.
- **Capturas privadas y fuera del repo**: `$AK_BASELINE_CAPTURE_DIR` contiene código y conversación completa; dejalo fuera de cualquier repositorio Git. El envoltorio fija `0700` en el directorio y `0600` en cada archivo sin tocar el `umask` del hijo.
- **No hagas**:
  - no corras `dangerouslySkipPermissions: true` en el host personal;
  - no montes `$HOME` completo en la VM/contenedor;
  - no guardes `$AK_BASELINE_CAPTURE_DIR` ni los mapas de IDs dentro de este repositorio.

### Cuota de la suscripción y prueba corta previa

Esta corrida consume la cuota de tu suscripción de Claude:

- Fijá **topes diarios bajos** desde el primer día (`maxDailyRuns` y `maxDailyCostCents`).
- **Mirá el consumo de cuota todos los días**.
- **Regla de freno**: no lances trabajo nuevo al llegar al **70 %** de la cuota y **pará todo al 85 %**.
- **Prueba corta obligatoria (1 día, 2 casos)**: antes de lanzar los 30 casos de la semana completa, corré **dos casos durante un día** y completá todo el circuito (`paperclip-claude-capture.sh` → worktrees aislados → `baseline import --captures` → `baseline-verify-cases.sh` → `baseline compute`). Recién cuando la captura, los worktrees y el cálculo cierren sin errores pasá a la semana completa.

## 2. Qué instalar y con qué versión

Las versiones fijadas del proyecto viven en `infra/versions.toml`:

- **Claude Code CLI**: `2.1.292` (canal `stable`, `infra/versions.toml`).
- **RTK**: `rtk-oss` `1.0.1` (edición Apache-2.0, `infra/versions.toml`).
- **Paperclip**: repositorio `paperclipai/paperclip`. Opciones y adaptador verificados en el commit `02addd8598d34401ba0189cb210de657222c7361` (anotá la versión o commit exacto que instales en la cabecera de datos crudos).
- **AgentKernel (`ak-evals`)**: compilado desde este repositorio (`cargo build -p ak-evals`).

## 3. Por qué se usa el envoltorio de captura

En el código público de Paperclip (`02addd8598d34401ba0189cb210de657222c7361`), el adaptador `claude_local` suma `inputTokens + cacheCreationInputTokens` en un único campo `inputTokens` (`packages/adapters/claude-local/src/server/parse.ts:36-52`, `:111-115`, `:157-161`) y la tabla `cost_events` solo guarda tres contadores (`inputTokens`, `cachedInputTokens`, `outputTokens`, `packages/db/src/schema/cost_events.ts:47`). Eso pierde la separación entre `input`, `cache_write_5m` (1,25×) y `cache_write_1h` (2,0×) que exige ADR-0010.

En cambio, cuando `engine = "cli"`, Paperclip ejecuta `adapterConfig.command` (`packages/adapters/claude-local/src/server/execute.ts:192`) con `--print --output-format stream-json --verbose` (`execute.ts:904`). Por eso el kit usa `scripts/paperclip-claude-capture.sh` como `command`:

- deja pasar stdin, stdout (byte a byte), stderr, señales y código de salida sin cambios;
- escribe `<id>.meta.json` **al empezar** y lo completa atómicamente al terminar: si Paperclip corta por timeout matando el grupo de procesos con `SIGKILL` (`packages/adapter-utils/src/server-utils.ts:147`), la captura no se pierde y el importador la cuenta e importa como `truncated`;
- crea `$AK_BASELINE_CAPTURE_DIR` con `0700` y los archivos con `0600` sin modificar el `umask` del proceso hijo;
- `ak-evals baseline import` extrae exactamente `ak_drivers::RunUsage::billable_by_model()` (los 5 contadores por modelo, sin reclasificar) y cuenta en `cache_write_unsplit_tokens` los tokens de escritura que llegaron sin desglose de TTL.

## 4. Cómo configurar Paperclip (árbol por caso, flags de ahorro y RTK)

### Un árbol por caso desde el commit base (`git_worktree`)

Si todos los issues comparten el mismo directorio no existe «el árbol final de cada caso». En Paperclip (`02addd8598d34401ba0189cb210de657222c7361`) el aislamiento por issue se configura con `executionWorkspacePolicy` en el proyecto (`packages/shared/src/types/workspace-runtime.ts:85-99`, `:172-186`; `packages/shared/src/validators/project.ts:13-41`):

```json
{
  "enabled": true,
  "defaultMode": "isolated_workspace",
  "workspaceStrategy": {
    "type": "git_worktree",
    "baseRef": "ca602961292549402d940f2670f2080518f8adee",
    "branchTemplate": "{{issue.identifier}}-{{slug}}",
    "worktreeParentDir": "/ruta/fuera/del/repo/worktrees"
  }
}
```

- `realizeExecutionWorkspace` (`server/src/services/workspace-runtime.ts:3512-3608`) crea un worktree propio por issue en `<worktreeParentDir>/<branchName>` (por defecto `<repoRoot>/.paperclip/worktrees/<branchName>` si se omite `worktreeParentDir`).
- `resolveAuthoritativeBaseRef` (`server/src/services/workspace-runtime.ts:2642-2648`) acepta un SHA completo (`ca602961292549402d940f2670f2080518f8adee`) y, si resuelve localmente, lo usa verbatim sin intentar `git fetch` de ningún remoto.
- Si configurás la estrategia a nivel de agente, `adapterConfig.workspaceStrategy` acepta el mismo objeto (`packages/adapters/claude-local/src/index.ts:83`, `packages/adapters/claude-local/src/ui/build-config.ts:53-55`).

### Adaptador `claude_local`

En `adapterConfig` del agente (solo dentro de la VM/contenedor aislado de la sección 1):

- `engine`: `"cli"` — **obligatorio** (`packages/adapters/claude-local/src/server/config-schema.ts:14-23`: por defecto es `"auto"`, que usa ACP y no invoca el binario de `command`).
- `command`: ruta absoluta a `scripts/paperclip-claude-capture.sh` (`execute.ts:192`).
- `model`: `"claude-sonnet-5-5"` (el mismo modelo de `roles/dev.toml`).
- `maxTurnsPerRun`: `30` (el mismo tope de `roles/dev.toml`; el valor por defecto de Paperclip es `300`, `docs/adapters/claude-local.md:37`).
- `dangerouslySkipPermissions`: `true` (solo en el entorno aislado de la sección 1).
- `env`:
  - `AK_BASELINE_REAL_CLAUDE`: ruta absoluta al binario real de `claude` (p. ej. `/usr/local/bin/claude`).
  - `AK_BASELINE_CAPTURE_DIR`: directorio **fuera de este repositorio** (p. ej. `/var/tmp/ak-baseline-captures/raw-streams`).
  - `AK_BASELINE_ROLE`: nombre del rol (p. ej. `"dev"`).

### Flags de ahorro del heartbeat

En `runtimeConfig.heartbeat` del agente (`server/src/services/heartbeat/timer-policy.ts:42-86`):

- `skipTimerWhenNoActionableWork`: `true` (apagada por defecto; evita despertares por timer sin trabajo en `todo`/`in_progress`, `doc/idle-agent-timers.md:20-23`).
- `maxDailyRuns`: tope diario bajo de corridas (entero ≥ 0; alias: `dailyRunLimit`, `dailyRunCap`, `maxRunsPerDay`).
- `maxDailyCostCents`: tope diario de gasto en centavos de USD (entero ≥ 0; alias: `dailyCostCentsLimit`, `dailySpendCentsLimit`, `dailyBudgetCents`).
- `enabled` e `intervalSec`: configuración del timer de Paperclip.

### RTK

Paperclip no integra RTK de serie (sin referencias en `02addd8598d34401ba0189cb210de657222c7361`). Para que el baseline incluya RTK:

- Instalá `rtk-oss` `1.0.1` en el entorno aislado donde corre la CLI de Claude Code.
- Configurá el hook `PreToolUse` de Claude Code para `Bash` apuntando a RTK (misma idea que `infra/sandbox/rtk/ak-rtk-hook.sh`), y verificá con `rtk gain` que reescribe los comandos durante la ejecución. **Sin verificar** en vivo con Paperclip (en T-28 no se ejecutó Paperclip ni la CLI real).

## 5. Cómo cargar los 30 casos de `evals/issues-limceron/`

1. Validá el set y anotá su `sha256`:
   ```bash
   cargo run -p ak-evals -- baseline validate-set evals/issues-limceron
   ```
2. Prepará la copia local de Limceron en la VM/contenedor en el commit base `ca602961292549402d940f2670f2080518f8adee` y quitá el remoto (`git remote remove origin`).
3. Creá en Paperclip un issue por cada `<id>.toml` (los 30 casos, sin `_set.toml`), usando `title` y `body` del TOML. No incluyas `verify_cmd` en el enunciado que ve el agente. **Sin verificar**: el formato exacto del endpoint HTTP de creación de issues en la versión de Paperclip que instales (ver `docs/reference/paperclip.md` para `Authorization: Bearer $PAPERCLIP_API_KEY`).
4. Guardá el mapa de IDs fuera del repo (p. ej. `/var/tmp/ak-baseline-captures/task-map.txt`), con una línea `<paperclip_issue_id> <case_id>` por caso. Si los agentes crean sub-issues o tareas propias fuera del set, anotá `<paperclip_issue_id> -` para marcarlas como trabajo real fuera del set:
   ```text
   # mapa <paperclip_issue_id> <case_id|->
   pc-issue-001 tb-001-build-gcc14
   pc-issue-002 tb-002-test-stage0-dep
   pc-subissue-9 -
   ```

## 6. Cómo importar todas las capturas (sin hacerlo a mano)

Durante la semana, `scripts/paperclip-claude-capture.sh` escribe en `$AK_BASELINE_CAPTURE_DIR` un par `<marca>-<run_id>-<pid>.jsonl` y `.meta.json` por cada invocación `stream-json` (las sondas `--version`, `--help` y `login` pasan directo sin generar archivos). El `id` de cada registro en el crudo es el nombre único de la captura (sin `.jsonl`), no `paperclip_run_id`, porque `claude_local` puede relanzar la CLI dentro de una misma corrida tras fallar `--resume` (`packages/adapters/claude-local/src/server/execute.ts:951`).

1. Creá el archivo NDJSON de datos crudos (p. ej. `evals/baseline/raw/paperclip.jsonl`, **solo cuando tengas la corrida real**) con la cabecera (`kind = "header"`, `schema = 1`):
   ```json
   {"kind":"header","schema":1,"tool":"paperclip","tool_version":"<versión o commit>","started_at":"<UTC inicio>","finished_at":"<UTC fin>","set_name":"limceron-auditoria","set_sha256":"<sha256 del paso 5>","flags":{"engine":"cli","maxDailyRuns":"<N>","maxTurnsPerRun":"30","model":"claude-sonnet-5-5","rtk":"1.0.1","skipTimerWhenNoActionableWork":"true","workspaceStrategy":"git_worktree"},"machine":"<SO, arch, RAM sin datos personales>"}
   ```
2. Importá el directorio completo de una vez (operación **idempotente**: reimportar las mismas capturas produce exactamente el mismo archivo, sin duplicar líneas; si un `id` ya existe con distinto contenido, la fusión **falla** en lugar de sobrescribir en silencio):
   ```bash
   cargo run -p ak-evals -- baseline import \
     --captures /var/tmp/ak-baseline-captures/raw-streams \
     --map /var/tmp/ak-baseline-captures/task-map.txt \
     --out evals/baseline/raw/paperclip.jsonl
   ```
   - **Regla de `actionable_work` y motivos sin tarea** (comprobados en Paperclip `02addd8598d34401ba0189cb210de657222c7361`, `packages/adapters/claude-local/src/server/execute.ts:263-271`):
     - con `paperclip_task_id` presente en `.meta.json`: se busca en `--map`:
       - `<case_id>` → `case_id = Some(...)`, `actionable_work = true`;
       - `-` → trabajo real fuera del set (`case_id = None`, `actionable_work = true`, suma al rol y a `[total]` y se informa separado de los despertares ociosos en `baseline.md`);
       - ausente del mapa → la importación **falla** listándolo.
     - sin `paperclip_task_id`:
       - `heartbeat_timer` (`server/src/services/heartbeat/scheduling.ts:1418-1423`, `run-state.ts:1105`): despertar periódico por timer sin tarea → **ocioso** (`case_id = None`, `actionable_work = false`).
       - `approval_approved`, `approval_rejected`, `approval_cancelled` (`server/src/routes/approvals.ts:228-252`, `:577-600`; `server/src/services/plugin-host-services.ts:2949-2964`): decisión sobre una aprobación sin issue asociado (`primaryIssueId == null`) → **trabajo fuera del set** (`case_id = None`, `actionable_work = true`).
       - `manual` / `null` (invocación manual vía `/agents/:id/wakeup` o `/agents/:id/heartbeat/invoke`, `server/src/routes/agents.ts:7283-7319`, `:7529-7548`), `onboarding_chat_greeting` (`server/src/services/heartbeat/queue.ts:3977`), y motivos libres de plugins (`plugin_invoke` / `plugin_session`, `server/src/services/plugin-host-services.ts:3084-3099`, `:3569-3586`): **ambiguos**, siguen fallando como `indecidibles` para que decidas explícitamente con el modo de archivo único.
     - cualquier captura sin `.meta.json` o sin `role` también **hace fallar la importación**.
   - Al terminar imprime el resumen: `capturas`, `importadas`, `corridas_multicaptura`, `fuera_del_set`, `truncadas`, `sin_cierre`, `sin_uso`, `sin_mapa`, `sin_meta`, `indecidibles`.
   - Para casos excepcionales (un archivo puntual que quedó indecidible), existe el modo de archivo único con `--actionable true|false` **obligatorio** (también rechaza sobrescribir un `id` existente con distinto contenido):
     ```bash
     cargo run -p ak-evals -- baseline import <archivo>.jsonl \
       --sidecar <archivo>.meta.json --id <run-id> --role dev \
       --actionable false --out evals/baseline/raw/paperclip.jsonl
     ```

## 7. Cómo correr `verify_cmd` sobre cada árbol final

Entregado = `verify_cmd` en verde (`verify_exit_code == 0`), nunca lo que declara el agente.

1. Armá un mapa `<case_id> <ruta_al_worktree_final>` (o un directorio con subdirectorios `<dir>/<case_id>`) cubriendo los 30 casos:
   ```text
   tb-001-build-gcc14 /ruta/fuera/del/repo/worktrees/PC-1-tb-001
   tb-002-test-stage0-dep /ruta/fuera/del/repo/worktrees/PC-2-tb-002
   ```
2. Ejecutá `scripts/baseline-verify-cases.sh`, que reutiliza `scripts/evals-limceron-check.sh` (contenedor desechable `--rm --network none` de `ak-sandbox:dev`, usuario `agent`) y fusiona de forma idempotente los `case_outcome` en el archivo crudo:
   ```bash
   scripts/baseline-verify-cases.sh \
     --trees /var/tmp/ak-baseline-captures/trees-map.txt \
     --out evals/baseline/raw/paperclip.jsonl
   ```
   - Si falta un caso, `baseline compute` fallará luego al validar.
   - **Sin verificar** con Docker real: en el entorno de T-28 Docker estaba caído, por lo que `scripts/baseline-verify-cases.sh` se probó con un `docker` falso en `PATH`. Falta la prueba real con la imagen `ak-sandbox:dev`.
   - Si además medís PR, merge, CI y revert en 48 h (definición ampliada de `docs/evals/README.md`), agregá los campos opcionales `pr_opened`, `pr_merged`, `ci_passed` y `reverted_within_48h` a los `case_outcome`.

## 8. Cómo calcular y comparar

```bash
cargo run -p ak-evals -- baseline compute \
  --raw evals/baseline/raw/paperclip.jsonl \
  --set evals/issues-limceron \
  --prices evals/baseline/prices.toml \
  --out-toml evals/baseline/baseline.toml \
  --out-md docs/evals/baseline.md
```

El cálculo es puro y determinista: usa `ak_ledger::price` sobre `evals/baseline/prices.toml` y falla si falta algún caso, si algún rol tiene 0 entregas, si hay modelos fuera de la tabla o corridas fuera de la ventana de la cabecera. Si hubo tokens de escritura sin desglose de TTL (`cache_write_unsplit_tokens`) o corridas con uso en cero, quedan contados en las limitaciones de `baseline.md`.

Para verificar que el harness lee el archivo generado:

```bash
just evals fake-host --baseline evals/baseline/baseline.toml
```

## 9. Qué revisar antes de commitear

Las salidas completas (`stream-json`, `.meta.json`, mapas de IDs y worktrees) quedan **siempre fuera del repositorio**. Antes de commitear `evals/baseline/raw/`, `evals/baseline/baseline.toml` y `docs/evals/baseline.md`, revisá que no contengan:

- tokens, claves de API, `PAPERCLIP_API_KEY` ni `CLAUDE_CODE_OAUTH_TOKEN`;
- nombres personales, usuarios del SO, correos ni ids de cuenta;
- rutas absolutas de tu máquina (`/Users/...`, `/home/...`);
- código privado, prompts ni fragmentos de transcripciones.

## 10. Condiciones para que la comparación valga

- **Mismo set y misma huella (`set_sha256`)**: los 30 casos exactos de `evals/issues-limceron/`.
- **Mismo commit base y árbol aislado por caso**: cada issue parte de `ca602961292549402d940f2670f2080518f8adee` en su propio `git_worktree`.
- **Mismo modelo que el rol `dev`**: `claude-sonnet-5-5` (`roles/dev.toml`).
- **Mismo tope de turnos**: `maxTurnsPerRun = 30`.
- **Diferencia en intentos por caso (`max_attempts`)**: Paperclip (`02addd8598d34401ba0189cb210de657222c7361`) **no tiene un campo `max_attempts` por issue** (los `maxAttempts` internos del servidor solo acotan reintentos de fallos transitorios de arranque o almacenamiento, no corridas de resolución de un issue). En la práctica se aproxima vigilando el tablero y cerrando/pausando un issue si superó `max_attempts` corridas (o asignando por tandas con `maxDailyRuns` bajo). **Sesgo que queda**: si Paperclip ejecuta más intentos que `max_attempts`, puede subir tanto su tasa de entrega (más oportunidades de pasar `verify_cmd`) como el numerador de tokens ponderados (más corridas gastadas); si se corta a mano, depende de la vigilancia humana. Anotá en `notes` de la cabecera cómo se controló.
- **Misma tabla de precios congelada**: `evals/baseline/prices.toml` (`prices_sha256` idéntico).
- **Misma definición de entrega**: `verify_cmd` en verde sobre el árbol final.

## 11. Decisiones que quedan para la persona

1. **Entorno aislado**: VM o contenedor dedicado para correr Paperclip con `dangerouslySkipPermissions: true`.
2. **Topes diarios de Paperclip**: valores concretos de `maxDailyRuns`, `maxDailyCostCents` e `intervalSec`, respetando los cortes al 70 % / 85 % de cuota.
3. **Composición de la empresa en Paperclip**: si corre solo el agente `dev` o también roles adicionales (sus tokens y despertares ociosos suman en `[total]`).
4. **Control de intentos por issue**: corte manual al llegar a `max_attempts` o dejar correr sin tope por issue (documentando el sesgo en `notes`).
5. **Repeticiones**: 1 pasada completa de los 30 casos o más repeticiones.
6. **Definición ampliada (PR/CI/48 h)**: si se registran los campos opcionales de PR/merge/CI/revert además de `verify_cmd`.
7. **Licencia de `evals/issues-limceron/`** (H52 de `docs/status/revision-humana.md`): confirmación final antes de publicar el baseline.
