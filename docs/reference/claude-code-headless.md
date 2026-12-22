# Referencia: Claude Code headless como arnés

Cómo la plataforma usa la CLI de Claude Code sin heredar su contexto por defecto. Las flags cambian entre versiones: antes de tocar el arnés (`crates/drivers/src/claude_cli/`), verificar cada una contra `claude --help` de la versión fijada en `infra/versions.toml` y registrar diferencias aquí.

## Invocación implementada (E4-S2, verificada contra 2.1.285 el 2026-10-06 y contra 2.1.292 el 2026-10-16)

```text
claude -p --output-format stream-json --verbose \
  --setting-sources= \
  --permission-mode dontAsk \
  --strict-mcp-config \
  --model <modelo del perfil> \
  --max-turns <según rol> \
  --tools <plan de herramientas del rol para el perfil (ADR-0066)> \
  --allowedTools <las mismas> \
  --system-prompt-file /ak/prompt/l0_l1.txt \
  [--append-system-prompt-file /ak/prompt/l2.txt] \
  --settings /ak/settings.json \
  [--mcp-config /ak/mcp.json] \
  [--resume <session_id>]
  < instrucción de la tarea por stdin
```

Reglas del arnés:
- Herramientas (E10-S3, ADR-0066): `--tools` y `--allowedTools` llevan `RunRequest::tools`, el plan del rol para el perfil (`[context.tools]`: sin búsqueda, solo el `subset`), no `tools` entero. El arnés fija `ENABLE_TOOL_SEARCH=false` después del filtro del proveedor: la CLI 2.1.287 tiene búsqueda de herramientas propia (`ToolSearch`, `shouldDefer` en herramientas como `WebFetch` y `NotebookEdit`, MCP diferido por defecto, `alwaysLoad` por servidor; leído del binario, sin ejecutar) y, sin la variable, podría diferir por su cuenta lo declarado. Prenderla queda para la primera corrida real.
- La instrucción de la tarea va por **stdin**, no como argumento (no aparece en la lista de procesos ni choca con `ARG_MAX`). Desde E10-S1 (ADR-0025) el worker manda por stdin la capa L2 compilada y no usa `--append-system-prompt-file`: con `--system-prompt-snapshot` un resume vería una L2 vieja.
- El proceso arranca con `env_clear()`: solo recibe el `SandboxEnv` del pedido. Nada del entorno del worker (`DATABASE_URL`, `CARGO_*`...) llega al agente. Las credenciales viajan solo ahí (invariante 5); `SandboxEnv` imprime solo claves en `Debug` y redacta valores en stderr y mensajes de error.
- El proveedor ajusta el entorno antes de lanzar (`ProviderAdapter::prepare_env`). La suscripción aplica una **lista blanca** (`DEFAULT_ALLOWED_ENV`: `PATH`, `HOME`, `USER`, `LOGNAME`, `SHELL`, `LANG`, `LC_ALL`, `LC_CTYPE`, `TERM`, `TMPDIR`, `TZ`, `NO_COLOR`, `RTK_DB_PATH`, `RTK_TEE_DIR`, más `FactoryConfig::allowed_env`) y bloquea siempre, aunque estén en la lista, los prefijos `ANTHROPIC_`, `CLAUDE_CODE_USE_` y `AWS_` y los nombres `CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR`, `CLAUDE_CODE_OAUTH_TOKEN`, `CLAUDE_CODE_OAUTH_REFRESH_TOKEN`, `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR`, `CLAUDE_CODE_GATEWAY_TOKEN_FILE_DESCRIPTOR`, `CLAUDE_CODE_WEBSOCKET_AUTH_FILE_DESCRIPTOR` y `AK_RELAY_OAUTH_TOKEN`: los primeros cambian de proveedor, de credencial o de endpoint, y los de OAuth/descriptor garantizan que el token de la suscripción nunca viaje en el entorno de la CLI (ADR-0078: el arnés lo extrae antes de `prepare_env` y lo entrega por `socketpair` en FD 3).
- Tope de tiempo obligatorio (`RunRequest::timeout`). La CLI corre en un grupo de procesos propio; al vencer se mata el grupo entero (`killpg`), así caen también los nietos que heredaron stdout. Resultado `Failed(Timeout)` con el uso medido hasta ese momento. Si la CLI termina y algo de su grupo sigue vivo en segundo plano, también se mata: nada sobrevive a la corrida ni retiene el pipe.
- Todo texto que viene del proceso (`errors`, extracto de línea corrupta, mensajes de API, login y límite, cola de stderr, `session_id`, nombres de modelo) se redacta con el entorno completo del pedido antes de quedar en el `RunResult`, sobre el texto completo y antes de recortarlo, reemplazando los valores de más largo a más corto. Una señal de límite gana sobre un timeout posterior (se conserva `UsageLimit` y la pausa del rol).
- Dónde corre lo decide el `Launcher` (E3-S1, ADR-0019): en modo docker, `claude` corre en un contenedor por corrida como `agent`, con `HOME=/home/agent` de la imagen, el `cwd` montado en `/workspace` y `--system-prompt-file`/`--settings` en `/ak` (solo lectura). La CLI respeta `HTTPS_PROXY`, que el worker inyecta cuando hay red interna con proxy; la lista blanca de egress hoy es solo `api.anthropic.com` (con `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`). Verificar con la primera corrida real que el login con `CLAUDE_CODE_OAUTH_TOKEN` no necesite otro dominio.

## Flags verificadas en 2.1.285 (revisadas en 2.1.292)

Revisión del 2026-10-16 (D2, bump a 2.1.292, canal `stable`): dentro de la imagen del sandbox, `claude --help` sigue listando `-p`, `--output-format`, `--verbose`, `--setting-sources`, `--settings`, `--permission-mode` (con `dontAsk`), `--strict-mcp-config`, `--model`, `--tools`, `--allowedTools`, `--mcp-config` y `--resume`; `claude auth status --help` mantiene `--json` como formato por defecto; y el binario sigue declarando las ocultas `--system-prompt-file`, `--append-system-prompt-file`, `--max-turns` (mismo texto de ayuda), `--system-prompt-snapshot` y el subtipo `error_max_turns` (búsqueda de texto sobre el binario, sin ejecutar nada que llame a un modelo). El CHANGELOG de 2.1.286 a 2.1.292 no trae cambios incompatibles para el arnés; a favor: un `PreToolUse` cuyo matcher falla ahora bloquea la herramienta, las reglas de permisos se aplican también al input reescrito por un hook (`updatedInput` de RTK) y `auth status` informa `api_key` (no `claude.ai`) para una sesión de Console con API key.


Fuente: `claude --help`, `claude auth --help`, `claude auth status --help` y, para las ocultas, las declaraciones del propio binario (`strings` sobre `/opt/homebrew/Caskroom/claude-code/2.1.285/claude`). No se ejecutó nada que llame a un modelo.

| Flag | Estado en 2.1.285 | Nota |
|---|---|---|
| `-p`, `--output-format stream-json`, `--verbose` | en `--help` | |
| `--setting-sources <sources>` | en `--help` | Lista separada por comas de `user, project, local`. El parser hace `if (e === "") return []`: la cadena vacía es válida y no carga ninguna fuente. Usamos `--setting-sources=` (la misma forma que la CLI usa internamente). |
| `--settings <file-or-json>` | en `--help` | Convive con `--setting-sources` vacío; es el único canal de hooks (RTK, PEP). En docker lleva el hook `PreToolUse` de Bash de RTK (E3-S3, ADR-0029); que la CLI lo ejecute y respete `updatedInput`/`deny` solo está probado con el falso: verificarlo en la primera corrida real. |
| `--system-prompt-file <file>`, `--append-system-prompt-file <file>` | **ocultas** (no salen en `--help`) | Declaradas en el binario y citadas en la ayuda de `--bare`. Existen `--system-prompt` y `--append-system-prompt` con texto inline. |
| `--max-turns <turns>` | **oculta** (`hideHelp`) | "Maximum number of agentic turns in non-interactive mode". Al alcanzarlo, `result.subtype = "error_max_turns"`. |
| `--model`, `--resume`, `--mcp-config`, `--strict-mcp-config` | en `--help` | |
| `--allowedTools` / `--allowed-tools` | en `--help` | |
| `--tools <tools...>` | en `--help` | Fija qué herramientas *existen* (y entran al prompt); `""` desactiva todas. La referencia original no la usaba. |
| `--permission-mode <mode>` | en `--help` | Opciones: `acceptEdits, auto, bypassPermissions, manual, dontAsk, plan`. `dontAsk` niega sin preguntar lo que no está permitido. |

Diferencias con la invocación de referencia anterior:
- `--setting-sources ""` → `--setting-sources=` (equivalente; confirmado que `""` es válido).
- Se agregó `--tools` (L0 mínimo: solo las definiciones del rol) además de `--allowedTools`.
- Modo de permisos concreto: `--permission-mode dontAsk`. Existe además `--permission-prompts none` (nadie responde prompts); no hace falta con `dontAsk`.
- `--system-prompt-file`, `--append-system-prompt-file` y `--max-turns` funcionan pero están ocultas: un bump de versión puede quitarlas sin aviso en `--help`. Revisarlas con `strings` en cada bump (L-001).

Flags que se evaluaron y **no** se usan:
- `--bare`: salta los hooks de settings (perderíamos RTK y el PEP) y solo acepta `ANTHROPIC_API_KEY`, no el login de la suscripción.
- `--restricted`: ignora settings de usuario/proyecto/local como queremos, pero quita Bash salvo que `--tools` lo nombre, rechaza `bypassPermissions` y exige aprobación humana para escribir archivos de git y de configuración. Puede servir para roles de solo lectura; evaluarlo con E6-S5.
- `--exclude-dynamic-system-prompt-sections`: solo aplica con el system prompt por defecto; con `--system-prompt-file` se ignora.
- `--system-prompt-snapshot` (por defecto `on`): la CLI graba el system prompt la primera vez y lo reutiliza tal cual en cada resume. Relevante para L-002: un `--resume` no puede cambiar L0/L1.
- `--no-session-persistence`: rompería `--resume`.

## Sesiones y `--resume` (E4-S4, ADR-0051)

- La CLI guarda cada conversación en `$HOME/.claude/projects/<cwd saneado>/<session_id>.jsonl` y `--resume <id>` la busca ahí: hace falta el **mismo `HOME` y el mismo `cwd`**. Por eso una corrida que reanuda usa el `cwd` y el `.home` de la corrida que abrió la sesión (`RunPaths::resuming`). En docker el `HOME` es el de la imagen y se pierde con el contenedor: ahí no se reanuda (`no_session_store`).
- Si la sesión no está, la CLI sale con error sin evento `result` (`missing_result`); la política no vuelve a intentar `--resume` en el wake siguiente (`previous_failed`).
- El id viene del stream (`system/init` o `result`); antes de guardarlo o pasarlo a `--resume` se valida `^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$` (nunca puede pasar por una opción).
- Con `--system-prompt-snapshot` el resume conserva el system prompt original: la política exige el mismo `l0_hash` y el mismo perfil. L2 sigue yendo por stdin.
- Herramientas que lee el extractor del handoff: `Edit`, `Write`, `MultiEdit` (`file_path`), `NotebookEdit` (`notebook_path`) y `TodoWrite` (`todos[].content/status`). Con `strings` sobre el binario instalado 2.1.287 (la versión fijada en `infra/versions.toml` es 2.1.292, no instalada aquí) aparecen todos esos nombres, pero también `TaskCreate`/`TaskUpdate`: si la CLI fijada usa las tareas nuevas en lugar de `TodoWrite`, `done`/`pending` del handoff quedan vacíos y solo cuentan el resumen y los archivos. Verificar en la primera corrida real.
- **Sin verificar con la CLI real** (no se ejecuta `claude -p`): que acepte `--system-prompt-file` junto con `--resume`, el saneado exacto del `cwd` y que el primer turno reanudado lea del cache. El falso emula la persistencia en `success`, `max_turns` y `ask_human`.

## Formato stream-json asumido

Cada línea de stdout es un objeto JSON con `type`. Tipos que lee el parser (`crates/drivers/src/claude_cli/stream.rs`); cualquier otro tipo (`user`, `stream_event`, `system/api_retry`, ...) se ignora:

- `system` / `subtype: "init"`: `session_id`, `model`, `tools`, `apiKeySource`, `claude_code_version`.
- `assistant`: `message.{id, model, content[], usage}`, `parent_tool_use_id`, `error?`, `session_id`.
  - `usage`: `input_tokens`, `cache_creation_input_tokens`, `cache_read_input_tokens`, `output_tokens`, y `cache_creation.{ephemeral_5m_input_tokens, ephemeral_1h_input_tokens}`.
  - **Trampa:** la CLI emite **un evento por bloque de contenido** (thinking, tool_use, text) con el **mismo `message.id` y el uso repetido**. Sumar eventos duplica el uso. El parser toma el **máximo campo a campo** de cada `message.id` (un evento tardío con menos salida no achica lo medido, aun sin `result`).
  - **Salida parcial por turno (verificado con la CLI 2.1.292 el 2026-12-18, `docs/evals/primera-corrida.md`):** en la CLI real, `usage.output_tokens` de cada mensaje `assistant` es una medida parcial tomada antes de que termine el mensaje; el total exacto solo viene en `result` (`result.usage` y `result.modelUsage`), mientras que entrada, escritura y lectura de cache sí suman exacto. Consecuencias: el asiento del ledger es exacto (`RunUsage::billable_by_model` suma el exceso informado por `modelUsage`), pero el aviso por turno a la guarda de presupuesto (`on_turn`) y `runs.context_tokens` cuentan la salida de menos durante la corrida (en las dos corridas reales, entre 32 % y 34 % de la salida). `RunUsage::matches_reported` exige igualdad en entrada, escritura y lectura de cache y toma la salida por turno como cota inferior (`reported.output >= sum.output`).
  - `error` (en el mensaje sintético que la CLI fabrica ante un error de API, `model: "<synthetic>"`, uso en cero): `authentication_failed, oauth_org_not_allowed, account_on_hold, verification_required, billing_error, rate_limit, overloaded, invalid_request, model_not_found, server_error, unknown, max_output_tokens, cloud_credential_error`.
  - Mensajes con `parent_tool_use_id` (subagentes) no entran en el total del loop principal.
- `rate_limit_event` (verificado con la CLI 2.1.292 el 2026-12-18, `docs/evals/primera-corrida.md`): `rate_limit_info.{status: allowed|allowed_warning|rejected, resetsAt (epoch s), rateLimitType: five_hour|seven_day|seven_day_opus|seven_day_sonnet|..., overageStatus?, overageDisabledReason?, isUsingOverage?, unifiedWindows?: {<rateLimitType>: {utilization (0..1), resetsAt (epoch s)}}}`. Los campos de overage no se parsean. El parser toma `utilization` y `resetsAt` del nivel superior si vienen (formato heredado, soportado) y, si no, de `unifiedWindows[<rateLimitType>]`, ignorando otras ventanas del mapa; un `unifiedWindows` mal formado se trata como sin utilización para no perder la muestra ni `rejected`.
- `result`: `subtype` (`success`, `error_during_execution`, `error_max_turns`, `error_max_budget_usd`, `error_max_structured_output_retries`), `is_error`, `num_turns`, `session_id`, `result` (texto), `usage`, `modelUsage`, `total_cost_usd` (orientativo), `errors[]` (en los subtipos de error), `api_error_status`.
  - `result.usage` es **solo el loop principal** (el schema del SDK lo dice: "MAIN AGENT LOOP ONLY — excludes Task subagent, sidechain, and auxiliary model calls"). La suma por turno se compara contra este total (`RunUsage::matches_reported`).
  - `result.modelUsage` (por modelo, camelCase: `inputTokens`, `outputTokens`, `cacheReadInputTokens`, `cacheCreationInputTokens`, `costUSD`) incluye subagentes y llamadas auxiliares, pero **sin separar TTL**. Lo que informe por encima de lo medido por turno se asienta como uso extra del modelo, con la escritura asignada a 5m.

Cada corrida termina en un `RunOutcome`:

| Señal (en orden de prioridad) | Resultado | Estado de la corrida |
|---|---|---|
| no se pudo lanzar el binario | `Failed(Spawn)` | `failed` |
| `error: authentication_failed`, o texto de error "Not logged in" / "Invalid API key" / "Please run /login" | `Failed(NotLoggedIn)` | `failed` |
| `rate_limit_event` con `status: rejected`, texto "You've hit your … limit" / "usage limit", o el formato heredado `"Claude AI usage limit reached\|<epoch>"` (de ahí sale `resets_at`) | `Failed(UsageLimit { resets_at, limit_type })` | `failed` |
| `error: rate_limit` o `api_error_status: 429` sin las señales anteriores | `Failed(RateLimited)`; **solo la suscripción** lo reclasifica como `UsageLimit` (`ProviderAdapter::refine_outcome`) | `failed` |
| venció `RunRequest::timeout` | `Failed(Timeout)` | `failed` |
| `RunRequest::cancel` activada (el worker perdió el lease) | `Failed(Cancelled)` | `failed` |
| una línea que no es JSON u objeto sin `type` | `Failed(CorruptOutput { line })` | `failed` |
| sin evento `result` | `Failed(MissingResult)` | `failed` |
| `result.subtype = success` y `!is_error` | `Completed` | `finished` (`completed`) |
| `result.subtype = error_max_turns` | `MaxTurns` | `finished` (`max_turns`) |
| otro error | `Failed(Api)` o `Failed(Execution)` | `failed` |

El texto de `result` solo se interpreta si `is_error`: una respuesta normal puede mencionar "/login". En todos los casos se conserva el uso medido hasta el corte: la corrida produce asiento (invariante 3; una corrida sin uso produce un asiento en cero).

Los casos están grabados en `crates/drivers/tests/fixtures/stream/*.jsonl` (incluida la traza real `real_2_1_292_hola.jsonl`, CLI 2.1.292 del 2026-12-18) y los emite el `claude` falso (`tests/fixtures/fake-claude`). Si una versión nueva cambia el formato, actualizar primero los fixtures con una salida real revisada a mano.

## Asientos en el ledger

`ak_drivers::ledger_drafts(ctx, usage)` convierte el uso de una corrida en `EntryDraft` de `ak-ledger`: un asiento por modelo y por TTL de escritura de cache (si un turno escribe en 5m y 1h, el segundo asiento lleva solo la escritura de 1h, sin repetir input ni output). La suscripción informa `provider_cost_micros = 0` (tarifa plana); los tokens ponderados se calculan igual con la tabla de precios.

Un modelo que no está en la tabla (p. ej. `claude-opus-5-5[1m]`, que la CLI informa para el contexto de 1M, o un id auxiliar nuevo en `modelUsage`) **no se descarta**: `ak_ledger::price` lo asienta marcado `unpriced`, con los tokens crudos completos, `weighted_tokens` con el `r_out` máximo de la tabla (conservador), `cost_micros` NULL salvo que el proveedor informe costo, y la `price_version` vigente.

## Suscripción: login y límite (E4-S5)

- **Login sin `HOME` del usuario (ADR-0018, ADR-0078):** el worker le da a cada corrida un `HOME` vacío propio; quien opera declara `CLAUDE_CODE_OAUTH_TOKEN` (generado con `claude setup-token`) en `AK_AGENT_ENV`, y el arnés lo extrae antes de filtrar el entorno para entregarlo a la CLI exclusivamente por el descriptor 3 (`socketpair` + `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR=3`, nunca como variable de entorno). Con el token, `auth status --json` informa `authMethod: "oauth_token"` (verificado por QA con la CLI real, sin llamar al modelo).
- **Login:** `claude auth status --json` (verificado con `claude auth status --help`: `--json` es el formato por defecto). En 2.1.285 imprime `{loggedIn, authMethod, apiProvider, analyticsDisabled, projectsDirectory, configDirectory, apiKeySource?, email?, orgId?, orgName?, subscriptionType?}` y sale con 0 si hay login y 1 si no (leído del binario, no ejecutado). El health check exige `loggedIn: true`, salida 0 y `authMethod` `"claude.ai"` u `"oauth_token"`; con otra credencial (p. ej. `api_key`) falla con `NotSubscription`. Solo se leen esos dos campos: el email y la organización no se guardan ni se loguean.
- **Límite agotado:** se clasifica como `UsageLimit` con `resets_at` y `limit_type` del `rate_limit_event`. El adaptador devuelve `RoleDirective::Pause { reason: subscription_quota, resets_at, notification }`. El worker (ADR-0018) deja de tomar jobs del rol hasta `resets_at` (estado en memoria) y agrega el evento `role.paused` con la notificación; la pausa persistida y el envío por canal siguen pendientes (E5-S2/E7-S3).
- **Uso interno solamente:** Anthropic no permite ofrecer el login de claude.ai ni sus límites a terceros. La fábrica rechaza el perfil `subscription` fuera del tenant interno (E4-S1).
- `claude -p` y el Agent SDK cuentan contra el plan de suscripción mientras Anthropic no cambie la política (en junio de 2026 pausó un cambio anunciado y avisará antes de retomarlo).

## Token por descriptor de archivo heredado (verificado en 2.1.292 el 2026-12-22, ADR-0078)

Para sacar `CLAUDE_CODE_OAUTH_TOKEN` del entorno de las herramientas (H15, ADR-0078), se inspeccionó el binario fijado `/usr/local/bin/claude` (**2.1.292**) dentro de `docker run --rm --network none ak-sandbox:dev` (sin red, sin ejecutar `claude -p` ni el modelo y sin tokens reales) y se probó `claude auth status --json` con valores inventados.

**Qué se buscó en el binario (`grep -a -o ... /usr/local/bin/claude`):**
- `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR`, `CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR`, `wellKnownPath:dRe,label:"OAuth token"`, `skipInReviewOrigin`, `readInheritedFdSync`, `function lbr(`, `function ss()`, `function phr(`, `function OK()`, `var RK=`, `q8t=`, `process\.env\.CLAUDE_CODE_OAUTH_TOKEN[^_]`, `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB`, `/proc/self/`, `process.execPath`, `readFileSync.*execPath`.

**Qué se encontró en el binario (2.1.292):**
- **Variables de descriptor soportadas:** `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR` (27 apariciones; función `L0()`), `CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR` (función `Fne()`), `CLAUDE_CODE_GATEWAY_TOKEN_FILE_DESCRIPTOR` (`Mst()`) y `CLAUDE_CODE_WEBSOCKET_AUTH_FILE_DESCRIPTOR`.
- **Tope interno de lectura del descriptor (`q8t=` / `uRe`):** `65536` bytes (`Uhs(fd, {maxBytes: uRe})`). En AgentKernel el lanzador impone un tope menor (`4096` bytes + `O_NONBLOCK` en el extremo de escritura) para no bloquear en el búfer `AF_UNIX` de macOS (`8192` bytes).
- **Diferencia de alcances OAuth por defecto (`function OK()`):** la rama por variable (`CLAUDE_CODE_OAUTH_TOKEN`) asigna `scopes: Ck()` (`["user:inference"]`), mientras que la rama por descriptor (`L0()`) asigna `scopes: J_o() ?? Ck(RK)` (`["user:inference", "user:ccr_inference", "user:file_upload"]`, salvo que `CLAUDE_CODE_OAUTH_SCOPES` esté definida). Los consumidores de `user:ccr_inference` (`vTe()` para extensión de Chrome y `fd()`, que además exige token de sesión remota) no se activan en `claude -p`.
- **Orden de precedencia (`cmr`):** `ANTHROPIC_AUTH_TOKEN` → `CLAUDE_CODE_OAUTH_TOKEN` → `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR` → `apiKeyHelper` → perfil → `claude.ai`. Si `CLAUDE_CODE_OAUTH_TOKEN` existe en el entorno, gana sobre el descriptor.
- **Socket vs tubería/archivo en los lectores síncrono (`D()`) y asíncrono (`khr`/`sdo` → `y()`):** `lbr(fd)` evalúa `fstatSync(fd).isSocket()`.
  - Cuando el descriptor es un **socket** (`socketpair`, `lbr(fd) === true`) y `!CLAUDE_CODE_REMOTE && typeof process.send !== "function"`: lee directamente del descriptor hasta `\n` o EOF (`Uhs` → `he` → `ie(..., {untilNewline:!0})`), **cierra el descriptor en `finally { F(e) }`**, guarda el valor en memoria (`TW` / `JG`) y **borra la variable de entorno** (`delete process.env[e], eUn(e)`).
  - Cuando es una **tubería (`pipe`/FIFO) o archivo regular** (`lbr(fd) === false`): abre `/proc/self/fd/${fd}` (`I4e`), lo que **deja abierto el descriptor original**, **no borra** `process.env.CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR` y falla con `ENOENT` en macOS.
- **Respaldo en disco (`function k`, `function h`):** ambas escriben `/home/claude/.claude/remote/.oauth_token` **únicamente** si `CLAUDE_CODE_REMOTE` es verdadero (`if (!a.CLAUDE_CODE_REMOTE) return;`). Fuera del modo remoto no escribe el token a disco.
- **Entorno de subprocesos (`function ss`, `function phr`, `function uhr`):** `ss()` parte de `process.env` y elimina las claves de `CXt` (donde figuran `CLAUDE_CODE_OAUTH_TOKEN` y todas las `*_FILE_DESCRIPTOR`, pero **no** `ANTHROPIC_API_KEY`, que vive en `fdo`/`uhr()` y solo se filtra en modo HIPAA o scrub). Existen cuatro asignaciones a `process.env.CLAUDE_CODE_OAUTH_TOKEN` en el binario (`gUe`, `cli_worker_auth_refresh_adopted`, `MK` con callback/disco y `selfHostedRunnerMain`), ninguna alcanzable en `claude -p` cuando la variable arranca indefinida.
- **Auto-lectura / re-exec del binario (`process.execPath`, `/proc/self/`):** no aparecen llamadas `readFileSync` sobre `process.execPath`; los re-exec corresponden a autoupdater/self-heal (desactivado por `DISABLE_AUTOUPDATER=1`), `self-hosted-runner`, `tmux` interactivo, macOS TCC y runner interno de evals.
- **`CLAUDE_CODE_SUBPROCESS_ENV_SCRUB`:** limpia variables de secretos de los subprocesos, pero en el binario exige `bubblewrap` (`bwrap`) y fuerza `--permission-mode` a `"default"` (`function qcr`), anulando `--permission-mode dontAsk`. Descartada en ADR-0078.

**Qué se comprobó con `claude auth status --json` y valores inventados (`--network none`):**
- `socketpair` (`AF_UNIX`, `SOCK_STREAM`) en FD 3 con `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR=3` (sin `CLAUDE_CODE_OAUTH_TOKEN`): `loggedIn: true`, `authMethod: "oauth_token"`, `apiProvider: "firstParty"`, salida `0`; `grep` sobre `$HOME` no encontró el valor inventado en `.claude.json` ni en `.claude/`.
- `pipe` y archivo regular con `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR`: también devolvieron `loggedIn: true`, `authMethod: "oauth_token"`, salida `0`.
- `socketpair` vacío (EOF inmediato), descriptor cerrado (`99`) o valor no numérico (`notanumber`): `loggedIn: false`, `authMethod: "none"`, salida `1`.
- `socketpair` en FD 3 con `CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR=3`: `loggedIn: true`, `authMethod: "api_key"`, `apiKeySource: "ANTHROPIC_API_KEY"`, salida `0`, sin rastros en `$HOME`.

**Binario no legible (`0711 root:root`) → proceso no volcable (ADR-0078 ronda 2, A4):**
- En el kernel de Docker de desarrollo (`docker run --rm --network none --user 0 --entrypoint sh ak-sandbox:dev`): `/proc/sys/kernel/yama/ptrace_scope` no existe (`ENOENT`), `fs.suid_dumpable = 0`, `core_pattern = core` y `ulimit -c = 0`. Sin Yama, un proceso `agent` puede abrir `/proc/<pid>/mem` y `/proc/<pid>/environ` de otro proceso `agent` lanzado desde un binario legible `0755` (`seccomp.json` no bloquea `openat`/`lseek`/`read`).
- Comandos ejecutados (contenedores desechables `docker run --rm --network none --user 0 ... ak-sandbox:dev`, sobre una copia `/tmp/claude-x` en modo `0711` dueño `root:root`, sin tocar la imagen):
  - `t21a-nodump-probe.sh`: control con `/bin/sleep` (`0755`) → `uid_de_mem=10001`, `environ=legible`, `mem=abre`; con `/tmp/sleep-x` (`0711 root:root`) → `uid_de_mem=0`, `environ=Permission denied`, `mem=Permission denied`; `/tmp/claude-x --version` como `agent` → `2.1.292 (Claude Code)`, `rc=0`.
  - `t21a-nodump-auth.pl`: `/tmp/claude-x auth status --json` como `agent` con valor inventado por `socketpair` en FD 3 → `loggedIn: true`, `authMethod: "oauth_token"`, `rc_cli=0`, `archivos_con_el_valor_en_home=0`; un hermano `agent` observó `uid_de_mem=0`, `mem=Permission denied`, `environ=Permission denied`, `fd=Permission denied`.
  - Sonda ampliada (`probe-a4-extra.sh` y `probe-a4-proc.pl`): `/tmp/claude-x --help` (`rc=0`, 311 líneas) y `auth status --help` (`rc=0`, 8 líneas) funcionan; `sha256sum /tmp/claude-x` como `agent` falla con `Permission denied` (`rc=1`, impacta `scripts/sandbox-verify.sh` sección 1); en un proceso no volcable (`perl 0711 root:root` como `agent`), `/proc/self/{fd,status,maps}` y `readlink("/proc/self/exe")` funcionan, `/proc/self/{mem,environ}` y `open("/proc/self/exe")` dan `Permission denied`, y un hijo que ejecuta un binario legible `0755` vuelve a ser un proceso normal (`uid_de_mem=10001`) recibiendo `Permission denied` en `/proc/$PPID/{mem,environ,fd,maps}` del padre.

**Qué NO se pudo comprobar (requiere corrida real `claude -p`):**
- Que una llamada real al modelo autentique de punta a punta usando el token leído desde FD 3 (`socketpair`) con `/usr/local/bin/claude` en modo `0711 root:root` (sin golpear rutas que abran `/proc/self/exe` o `/proc/self/environ`).
- Que en tiempo de ejecución ni las herramientas `Bash` ni los hooks `PreToolUse` reciban el token ni vean FD 3 abierto (inspeccionado desde el host con `docker exec` mientras el contenedor vive).
- Que una sesión completa `claude -p` (o `--resume`) no escriba el token ni derivados en `$HOME/.claude/projects/.../*.jsonl`, `$HOME/.claude/shell-snapshots/` ni `$HOME/.claude.json`.

**Regla en bumps de versión (L-001):** en cada bump de `infra/versions.toml`, comprobar junto con las flags ocultas (`--system-prompt-file`, `--append-system-prompt-file`, `--max-turns`, `--system-prompt-snapshot`): (1) el contrato del descriptor `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR=3` sobre `socketpair` (positivo y negativo, nunca en `--help`), (2) el arranque y la protección no volcable con `/usr/local/bin/claude` en modo `0711 root:root`, y (3) que la CLI no cargue `bunfig.toml` (`preload`) ni `.env`/`.env.local` del directorio de trabajo (`just sandbox-verify`, sección 6, ADR-0078 §11, L-1034).

## Qué no controla la plataforma con este arnés

- Breakpoints de cache y TTL: los decide la CLI. Por eso las capacidades del arnés CLI son todas `false` y el compilador de contexto recibe el Null Object (no marca breakpoints). Aquí solo ayuda la agrupación por rol (ADR-0005).
- Un hash por conversación en el system prompt de la CLI, reportado por una auditoría independiente, rompería el cache compartido entre agentes del mismo rol. Medir el ratio real (E10-S4); si se confirma, el loop propio (E11-S1) es el camino para los roles de alto volumen.
- `--setting-sources=` evita settings de usuario/proyecto/local, pero las skills de `~/.claude/skills` y los plugins instalados dependen del `HOME`. El sandbox (E3-S1) debe darle a la CLI un `HOME` aislado; hasta entonces, el criterio "primer turno ≤ 15k" solo se prueba con el falso.

## Skills

- Al inicio entran solo nombre y descripción de cada skill; el cuerpo se carga al activarse. Mantener el set de skills fijo por rol para no romper L0.
- E10-S2 (ADR-0065) no usa la herramienta `Skill` de la CLI (no verificada con `--setting-sources=`, `--tools` del rol y `HOME` aislado; su índice no sería parte de nuestro L0): el índice va en L0 y el cuerpo, cercado, en `input/skills/` (`/ak/skills` en Docker), que el agente lee con `Read`.
- En el Agent SDK, `skills` y `plugins` permiten cargar skills desde rutas propias con `setting_sources=[]` (solo relevante para E19-S1).
