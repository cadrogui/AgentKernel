# ADR-0069 · Arnés de loop propio (Messages API de Anthropic)

Estado: propuesta · Fecha: 2026-10-20 · Historia: E11-S1 · Extiende ADR-0006, ADR-0030, ADR-0045, ADR-0059, ADR-0064 y ADR-0066

## Contexto
Hasta E11-S1 el único arnés era la CLI de Claude Code (`HarnessKind::ClaudeCodeCli`): ella decide los breakpoints de cache, las definiciones de herramientas que viajan y cómo se ejecutan. E11-S1 pide el otro lado del Bridge de ADR-0006: un loop que conduce la plataforma, con control total del prompt, los breakpoints y las herramientas. Tiene que vivir detrás del mismo `ExecutionPort` y la misma pila de decoradores (ADR-0030: medición, telemetría, presupuesto, reintento, handoff, redacción), pasar cada herramienta por el PDP antes de ejecutarla (ADR-0045), ejecutar en el sandbox de la corrida (ADR-0019) y dejar la traza redactada (ADR-0028). Las llamadas al modelo viven en `ak-drivers` (invariante 1) y dejan asiento (invariante 3).

El backlog nombra además Bedrock, Vertex, Foundry y OpenAI-compatible. El coordinador acotó la historia a la API de Anthropic con la credencial del broker de ADR-0059.

## Decisión

### 1. Alcance y apagado por defecto
- Arnés `OwnLoop` (`crates/drivers/src/own_loop/`) con un solo proveedor: `anthropic_api` (`AnthropicApiAdapter`). `own_loop` con `bedrock`, `vertex`, `foundry`, `openai_compat` o `local` es `FactoryError::NotImplemented` (queda para una historia aparte; la matriz de `validate_combination` ya las admite). El criterio 1 de E11-S1 (misma semántica en tres proveedores) **no** está cubierto.
- **Apagado.** `[own_loop] enabled` en `AK_OWN_LOOP_FILE` (por defecto `<AK_POLICIES_DIR>/own_loop.toml`, protegido; en el repo solo `policies/own_loop.toml.example`). Sin el archivo o con `enabled = false`, un perfil `own_loop` es `FactoryError::OwnLoopDisabled` y el worker no arranca con ese rol. Además el perfil tiene que estar en un rol de `roles/` (D6). Un archivo nombrado explícitamente que no existe es error de configuración.
- El archivo también fija `api_url` (`https://`, o `http://` solo a `127.0.0.1`/`localhost`/`[::1]` para los servidores falsos), `max_tokens` (32000), `tool_timeout_secs` (300) y `max_tool_output_bytes` (32 KiB).

### 2. ADR-0059 queda acotado a la CLI
La regla "un perfil `anthropic_api` nunca es principal ni `fallback_profile`" existía para que la CLI no terminara facturando por token sin querer. Ahora es `ProfileSpec::is_failover_api()` = CLI + `anthropic_api`: `Role::api_profile()`, el perfil del failover y el `is_api_profile` del worker solo miran eso. Un perfil `own_loop` + `anthropic_api` puede ser principal: lo habilitó un humano dos veces (archivo protegido y rol). La clave sigue siendo `api_key_credential` (kind `anthropic_api_key`); el broker ahora conoce la de **cualquier** perfil del rol, no solo la del failover.

### 3. Capacidades
`AnthropicApiAdapter::capabilities` informa `cache_ttl_1h`, `tool_search` y `prompt_cache_breakpoints`. La CLI sigue en `Capabilities::NONE`, así que la intersección CLI + API no cambia (test de fábrica). El perfil `own_loop` + API expone las tres: el plan de herramientas de ADR-0066 sale `deferred` para ese perfil.

### 4. Prompt y cache (ADR-0064)
- `system` = el texto de `input/l0_l1.txt` (los mismos bytes que la CLI y que `runs.prefix_hash`) en un bloque con `cache_control` (TTL 1h si el perfil lo tiene; si no, 5m). Si el pedido trae `append_system_prompt_file`, va como segundo bloque sin marca.
- `tools` = definiciones ordenadas por nombre (van antes del system en el prefijo cacheado). `messages[0]` = la tarea (L2, igual que el stdin de la CLI).
- El último bloque del último mensaje lleva otro breakpoint en cada llamada: el turno siguiente lee todo lo anterior (criterio 3). La historia es de solo agregar: los bloques del asistente vuelven tal cual (también `thinking` y los de búsqueda), las marcas se ponen sobre una copia.
- Sin `thinking` ni `tool_choice` (en Opus 5.5 forzar herramienta es 400; el pensamiento adaptativo es el default). La huella del plan (`runs.tools_fingerprint`) y el prefijo los registra el worker igual que para la CLI (deuda-cache).

### 5. Herramientas: servidor en el sandbox, PEP en el host
- **Un servidor por corrida** (`infra/sandbox/ak-own-tool-server.pl`, embebido con `include_str!`, no vive en la imagen): el arnés lo lanza con el `Launcher` como cualquier corrida (`run_id`, sin `verifier` ni `tool_job`), así en Docker es el contenedor `ak-run-<run_id>` bajo el relay (baja a `agent`, stdout en un socket que las herramientas no pueden abrir, QA D3), `on_spawn` avisa un solo handle y la recuperación no cambia. Habla una línea JSON por pedido. `perl` + `JSON::PP` están en la imagen (el relay ya es perl) y en macOS.
- **Herramientas** (nombres canónicos de la CLI, para que `risk.toml` y Cedar clasifiquen igual): `Bash`, `Read`, `Write`, `Edit`. Las demás del rol (`Grep`, `Glob`, MCP) no se declaran y se loguean. Varias `tool_use` de un mensaje se ejecutan en orden y vuelven todas en un solo mensaje de `tool_result`.
- **Salida recortada en origen** a `max_tool_output_bytes` sin cortar el pipe; cada herramienta en su grupo de procesos con tope propio. En modo host el servidor avisa cada grupo (`{"id","pgid"}`) y el arnés los mata al terminar: lo que quedó en segundo plano no sobrevive a la corrida (test). En Docker basta con eliminar el contenedor.
- **Rutas:** las herramientas de archivo resuelven `realpath` dentro del sandbox y rechazan una ruta que un enlace simbólico cambia (la política se decidió sobre la ruta escrita).
- **RTK (invariante 8):** en Docker el worker pasa `RunRequest::rtk_hook` = `/ak/rtk-hook.sh` y el servidor corre cada `Bash` por ese mismo hook (mismas guardas de `HOME`/`XDG_*`/`RTK_*`/`env -i` y reescritura a `rtk ...`; si el hook falla o deniega, no se ejecuta). El relay emite `ak_rtk_gain` al cerrar el servidor y el arnés la pasa al parser. En modo host no hay RTK, igual que con la CLI.
- **PEP en el host:** `RunRequest::pep` (configuración con `policies_dir` y `log_file` del host, `cwd` = `/workspace` como el PEP de la CLI y la revalidación del worker). Antes de cada llamada el arnés corre `ak_policy::pep::decide_hook` (el mismo de `ak-pep`) y agrega el `PepRecord` a `spool/pep/decisions.jsonl`; el worker lo convierte en `policy.decided` y en pedidos de aprobación o de herramienta larga sin cambios. `deny` → `tool_result` con error y la corrida sigue; `continue: false` (aprobación requerida, herramienta larga) → termina la corrida con `result` exitoso, como la CLI. Si el log no se puede escribir, no se ejecuta (falla cerrado). Sin `pep` el loop no arranca. El worker prepara el PEP para el loop propio **también en modo host**.
- **La clave nunca entra al sandbox:** el arnés la lee de `RunRequest::credentials` para el header `x-api-key` y no la agrega al entorno del servidor (L-830). Todo `tool_result` se redacta antes de volver al modelo.

### 6. Traza sintética y uso
El arnés escribe `stream.jsonl` en el host con la forma de stream-json de la CLI (`assistant` por respuesta con `id`, `model`, `usage` y `content`; `user` con los `tool_result`; `result` con totales y subtipo) y lo pasa por el mismo `StreamParser` y el mismo `TraceWriter`. Así no cambian: el uso por turno y `on_turn` (guarda de presupuesto), checkpoints y `AK-STATUS`, `AK-NEEDS-HUMAN`, el handoff por extracción, el registro de `Read` de skills (ADR-0065), la memoria (ADR-0068), la recuperación (`usage_from_stream`) ni la telemetría que compara la suma por turno con el total. El uso sale de `message_start.usage` (entrada, escritura de cache con su desglose 5m/1h, lectura) y `message_delta.usage` (salida); los campos que la API no informa quedan en 0. `price_version` lo pone el asiento como siempre. El canal que importa lo escribe el host: una herramienta no puede forjar uso ni el registro del PEP (a diferencia de ADR-0045, donde el log lo escribe el agente).

### 7. Fallas y cortes
- Una llamada que se corta después de `message_start` (error en el stream, conexión caída, tope o cancelación de la corrida) igual deja en la traza un `assistant` sin contenido con el uso que la API ya informó (entrada y escritura de cache; la salida, la del último `message_delta`): se cobró y se asienta (invariante 3, QA). Lo que la API facture después del corte, sin informarlo, no se ve.
- Topes del cliente: cada línea del stream ≤ 8 MiB y lo acumulado por deltas ≤ 8 MiB (`stream inválido` → `server_error`). El servidor de herramientas solo lee y escribe archivos regulares (un FIFO o `/dev/zero` colgaría o llenaría la memoria), lee por bloques (una línea gigante se recorta, no se acumula) y `Edit` rechaza archivos de más de 16 MiB (QA).
- HTTP 401/403 → `NotLoggedIn`; 429 → `RateLimited` (no pausa el rol); 529 o `overloaded_error` → `Api{overloaded}`; 5xx o un stream cortado → `Api{server_error}`; el resto → `Api{<tipo>}`. El reintento es del `RetryDecorator` en un wake nuevo: el arnés nunca reintenta dentro de la corrida.
- `stop_reason`: `tool_use` sigue, `pause_turn` vuelve a llamar con la historia, `end_turn`/`stop_sequence` cierra `completed`, cualquier otro (`max_tokens`, `refusal`) cierra con error de ejecución. `max_turns` del perfil cuenta llamadas al modelo → `MaxTurns`.
- La llamada corre en otro hilo con el tope que le queda a la corrida; el loop mira cancelación y tope cada 20 ms y, en una herramienta, mata el sandbox. Sin sesiones: `session_id = None`, cada wake es `fresh + handoff` (ADR-0051).

### 8. Cliente HTTP
`reqwest::blocking` con rustls en `ak-drivers` (el arnés es síncrono y corre en el hilo del driver), sin redirecciones; errores con `without_url()`. Header `anthropic-version: 2023-06-01`. Tests contra una Messages API FALSA local (`crates/drivers/tests/common/fake_anthropic.rs`, axum en su propio runtime): SSE como la real y cache de prefijo emulado (`cache_read > 0` solo si un pedido anterior escribió un breakpoint cuyo prefijo, sin marcas, es prefijo byte a byte del actual). Nunca la API ni la CLI reales.

## Consecuencias
- Encender el loop propio: `policies/own_loop.toml` con `enabled = true`, un perfil en un rol de `roles/`, la credencial `anthropic_api_key` en el catálogo con su permiso en `credentials.cedar` y un presupuesto (E5-S2). Todo por PR.
- Un rol con un perfil `own_loop` no carga mientras el loop esté apagado, aunque no sea el principal.
- Bedrock, Vertex, Foundry y OpenAI-compatible quedan pendientes (otra historia): el puerto y el servidor de herramientas no cambian, falta un adaptador de API por proveedor.
- `Grep`/`Glob`/MCP no están en el loop propio: un rol que dependa de ellas lo hace por `Bash`.
- `load_skill` no se agregó: las skills se leen con `Read` y el registro de uso no cambia.

## Riesgos residuales
- Sin verificar contra la API real: la forma exacta de `defer_loading` + `tool_search_tool_regex_20251119`, el TTL de 1h y el mínimo de tokens cacheables del modelo. La primera corrida real lo prueba.
- El servidor de herramientas responde por stdout: en modo host una herramienta (mismo uid) que alcance ese pipe (en Linux, `/proc/<ppid>/fd/1`) puede forjar la respuesta de su propia llamada y avisos `{"pgid"}`. Lo primero solo afecta lo que ve el modelo; uso, ledger y PEP no pasan por ahí. Un aviso falso haría que el arnés mate ese grupo al terminar: el arnés descarta `pgid` ≤ 1 y el grupo del propio worker (QA), pero otro grupo del mismo usuario sigue alcanzable. En Docker el relay lo impide y los avisos no se usan.
- Un `pgid` anotado podría reutilizarse entre que la herramienta terminó y el fin de la corrida (mismo riesgo que el grupo de la CLI en modo host).
- Credenciales R3 en modo host: `issue_credentials` solo las pide con el PEP en Docker (ADR-0062), así que una corrida del loop propio en modo host nunca recibe una R3 aunque su PEP corra en el host. Es la dirección segura; habilitarlo es otra decisión.
- La salida de herramientas va al modelo redactada con el redactor de la corrida: un secreto que no está en el entorno ni en las credenciales no se tapa (igual que con la CLI).
