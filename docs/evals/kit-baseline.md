# Guía del kit del baseline (Paperclip + RTK · E0-S5, RH-15)

Hoja de ruta para correr la semana del baseline con Paperclip sobre `evals/issues-limceron/` y calcular `evals/baseline/baseline.toml` y `docs/evals/baseline.md` de forma reproducible.

## 1. Qué instalar y con qué versión

Las versiones fijadas del proyecto viven en `infra/versions.toml`:

- **Claude Code CLI**: `2.1.292` (canal `stable`, `infra/versions.toml`).
- **RTK**: `rtk-oss` `1.0.1` (edición Apache-2.0, `infra/versions.toml`).
- **Paperclip**: repositorio `paperclipai/paperclip`. Opciones y adaptador verificados en el commit `02addd8598d34401ba0189cb210de657222c7361` (anotá la versión o commit exacto que instales en la cabecera de datos crudos).
- **AgentKernel (`ak-evals`)**: compilado desde este repositorio (`cargo build -p ak-evals`).

## 2. Por qué se usa el envoltorio de captura

En el código público de Paperclip (`02addd8598d34401ba0189cb210de657222c7361`), el adaptador `claude_local` suma `inputTokens + cacheCreationInputTokens` en un único campo `inputTokens` (`packages/adapters/claude-local/src/server/parse.ts:36-52`, `:111-115`, `:157-161`) y la tabla `cost_events` solo guarda tres contadores (`inputTokens`, `cachedInputTokens`, `outputTokens`, `packages/db/src/schema/cost_events.ts:47`). Eso pierde la separación entre `input`, `cache_write_5m` (1,25×) y `cache_write_1h` (2,0×) que exige ADR-0010.

En cambio, cuando `engine = "cli"`, Paperclip ejecuta `adapterConfig.command` (`packages/adapters/claude-local/src/server/execute.ts:192`) con `--print --output-format stream-json --verbose` (`execute.ts:904`). Por eso el kit usa `scripts/paperclip-claude-capture.sh` como `command`: deja pasar stdin, stdout, stderr, señales y código de salida sin cambios, y guarda aparte cada `stream-json` para que `ak-evals baseline import` extraiga los 5 contadores por modelo con el mismo `StreamParser` de `ak-drivers`.

## 3. Cómo configurar Paperclip (flags de ahorro y RTK)

### Adaptador `claude_local`

En la configuración del agente (`adapterConfig`):

- `engine`: `"cli"` — **obligatorio** (`packages/adapters/claude-local/src/server/config-schema.ts:14-23`: por defecto es `"auto"`, que usa ACP y no invoca el binario de `command`).
- `command`: ruta absoluta a `scripts/paperclip-claude-capture.sh` (`execute.ts:192`).
- `model`: `"claude-sonnet-5-5"` (el mismo modelo de `roles/dev.toml`).
- `maxTurnsPerRun`: `30` (el mismo tope de `roles/dev.toml`; el valor por defecto de Paperclip es `300`, `docs/adapters/claude-local.md:37`).
- `dangerouslySkipPermissions`: `true` (necesario en modo headless).
- `env`:
  - `AK_BASELINE_REAL_CLAUDE`: ruta absoluta al binario real de `claude` (p. ej. `/usr/local/bin/claude`).
  - `AK_BASELINE_CAPTURE_DIR`: directorio **fuera de este repositorio** (p. ej. `~/ak-baseline-captures/raw-streams`). Nunca dentro del repo.
  - `AK_BASELINE_ROLE`: nombre del rol (p. ej. `"dev"`).

### Flags de ahorro del heartbeat

En `runtimeConfig.heartbeat` del agente (`server/src/services/heartbeat/timer-policy.ts:42-86`):

- `skipTimerWhenNoActionableWork`: `true` (apagada por defecto; evita despertares por timer sin trabajo en `todo`/`in_progress`, `doc/idle-agent-timers.md:20-23`).
- `maxDailyRuns`: tope diario de corridas (entero ≥ 0; alias aceptados: `dailyRunLimit`, `dailyRunCap`, `maxRunsPerDay`).
- `maxDailyCostCents`: tope diario de gasto en centavos de USD, opcional (entero ≥ 0; alias: `dailyCostCentsLimit`, `dailySpendCentsLimit`, `dailyBudgetCents`).
- `enabled` e `intervalSec`: configuración del timer de Paperclip.

### RTK

Paperclip no integra RTK de serie (sin referencias en `02addd8598d34401ba0189cb210de657222c7361`). Para que el baseline incluya RTK:

- Instalá `rtk-oss` `1.0.1` en el entorno donde corre la CLI de Claude Code.
- Configurá el hook `PreToolUse` de Claude Code para `Bash` apuntando a RTK (misma idea que `infra/sandbox/rtk/ak-rtk-hook.sh`), y verificá con `rtk gain` que reescribe los comandos durante la ejecución. **Sin verificar** en vivo con Paperclip (en T-28 no se ejecutó Paperclip ni la CLI real).

## 4. Cómo cargar los 30 casos de `evals/issues-limceron/`

1. Validá el set y anotá su `sha256`:
   ```bash
   cargo run -p ak-evals -- baseline validate-set evals/issues-limceron
   ```
2. Prepará el repositorio de trabajo de Paperclip sobre el commit base exacto del set (`ca602961292549402d940f2670f2080518f8adee`, indicado en `evals/issues-limceron/_set.toml`).
3. Creá en Paperclip un issue por cada archivo `<id>.toml` (los 30 casos, sin `_set.toml`), usando `title` y `body` del TOML, y guardá el mapeo `<paperclip_issue_id> → <case_id>` fuera del repo. No incluyas el `verify_cmd` en el enunciado que ve el agente. **Sin verificar**: el formato exacto del endpoint HTTP de creación de issues de Paperclip en la versión que instales (ver `docs/reference/paperclip.md` para el encabezado `Authorization: Bearer $PAPERCLIP_API_KEY`).

## 5. Cómo capturar el uso y armar los datos crudos

Durante la semana, `scripts/paperclip-claude-capture.sh` escribirá en `$AK_BASELINE_CAPTURE_DIR` un par `<marca>-<run_id>-<pid>.jsonl` y `.meta.json` por cada invocación `stream-json` de `claude` (las sondas `--version`, `--help` y `login` pasan directo sin generar archivos).

1. Creá un archivo NDJSON de datos crudos (p. ej. `evals/baseline/raw/paperclip.jsonl`, **solo cuando tengas la corrida real**) empezando por la cabecera (`kind = "header"`, `schema = 1`):
   ```json
   {"kind":"header","schema":1,"tool":"paperclip","tool_version":"<versión o commit>","started_at":"<UTC inicio>","finished_at":"<UTC fin>","set_name":"limceron-auditoria","set_sha256":"<sha256 del paso 4>","flags":{"engine":"cli","maxDailyRuns":"<N>","maxTurnsPerRun":"30","model":"claude-sonnet-5-5","rtk":"1.0.1","skipTimerWhenNoActionableWork":"true"},"machine":"<SO, arch, RAM sin datos personales>"}
   ```
2. Importá cada captura a un registro `kind = "run"` (sin texto, rutas, prompts ni ids de cuenta):
   ```bash
   cargo run -p ak-evals -- baseline import \
     ~/ak-baseline-captures/raw-streams/<archivo>.jsonl \
     --sidecar ~/ak-baseline-captures/raw-streams/<archivo>.meta.json \
     --id <run-id> \
     --role dev \
     --case-id <case-id> \
     --actionable true \
     --out evals/baseline/raw/paperclip.jsonl
   ```
   - Para despertares sin issue (timer, mantenimiento, otros roles), omití `--case-id` y pasá `--actionable false` cuando no había trabajo accionable.
   - Si una corrida se cortó antes de emitir `result`, el importador suma los turnos medidos y marca `outcome = "truncated"`.

## 6. Cómo correr `verify_cmd` sobre el árbol final

Entregado = `verify_cmd` en verde (`verify_exit_code == 0`), nunca lo que declara el agente.

1. Para cada uno de los 30 casos (sin omitir ninguno: un caso sin resultado hace fallar el validador), tomá el árbol final que dejó Paperclip para ese caso y ejecutá el `verify_cmd` del TOML en el mismo entorno sin red que usa `scripts/evals-limceron-check.sh` (imagen `ak-sandbox:dev`, usuario `agent`, `--network none`).
2. Registrá una línea `kind = "case_outcome"` por caso y repetición:
   ```json
   {"kind":"case_outcome","schema":1,"case_id":"tb-001","repetition":1,"verify_exit_code":0,"verified_at":"2026-12-26T18:00:00Z","agent_declared_done":true}
   ```
   Si además medís PR, merge, CI y revert en 48 h (definición ampliada de `docs/evals/README.md`), agregá los campos opcionales `pr_opened`, `pr_merged`, `ci_passed` y `reverted_within_48h`.

## 7. Cómo calcular y comparar

```bash
cargo run -p ak-evals -- baseline compute \
  --raw evals/baseline/raw/paperclip.jsonl \
  --set evals/issues-limceron \
  --prices evals/baseline/prices.toml \
  --out-toml evals/baseline/baseline.toml \
  --out-md docs/evals/baseline.md
```

El cálculo es puro y determinista: usa `ak_ledger::price` sobre `evals/baseline/prices.toml` y falla si falta algún caso, si algún rol tiene 0 entregas, si hay modelos fuera de la tabla o corridas fuera de la ventana de la cabecera.

Para verificar que el harness lee el archivo generado:

```bash
just evals fake-host --baseline evals/baseline/baseline.toml
```

## 8. Qué revisar antes de commitear

Las salidas completas (`stream-json` y `.meta.json` de `$AK_BASELINE_CAPTURE_DIR`) quedan **siempre fuera del repositorio**. Antes de commitear `evals/baseline/raw/`, `evals/baseline/baseline.toml` y `docs/evals/baseline.md`, revisá que no contengan:

- tokens, claves de API, `PAPERCLIP_API_KEY` ni `CLAUDE_CODE_OAUTH_TOKEN`;
- nombres personales, usuarios del SO, correos ni ids de cuenta;
- rutas absolutas de tu máquina (`/Users/...`, `/home/...`);
- código privado, prompts ni fragmentos de transcripciones.

## 9. Condiciones para que la comparación valga

- **Mismo set y misma huella (`set_sha256`)**: los 30 casos exactos de `evals/issues-limceron/`.
- **Mismo commit base**: `ca602961292549402d940f2670f2080518f8adee` para cada caso.
- **Mismo modelo que el rol `dev`**: `claude-sonnet-5-5` (`roles/dev.toml`).
- **Mismos topes de ejecución**: `maxTurnsPerRun = 30`, mismos intentos por caso (`max_attempts` del TOML).
- **Misma tabla de precios congelada**: `evals/baseline/prices.toml` (`prices_sha256` idéntico).
- **Misma definición de entrega**: `verify_cmd` en verde sobre el árbol final.

## 10. Decisiones que quedan para la persona

1. **Topes diarios de Paperclip**: valores concretos de `maxDailyRuns` y `maxDailyCostCents`, e `intervalSec` del timer.
2. **Composición de la empresa en Paperclip**: si corre solo el agente `dev` o también roles adicionales (sus tokens y despertares ociosos suman en `[total]`).
3. **Repeticiones**: 1 pasada completa de los 30 casos o más repeticiones.
4. **Definición ampliada (PR/CI/48 h)**: si se registran los campos opcionales de PR/merge/CI/revert además de `verify_cmd`.
5. **Licencia de `evals/issues-limceron/`** (H52 de `docs/status/revision-humana.md`): confirmación final antes de publicar el baseline.
