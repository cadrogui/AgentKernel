# ADR-0046 · Ejecutable de hooks del sandbox y guarda de `Read`

Estado: aceptada · Fecha: 2026-10-15 · Historia: E3-S6 · Implementa ADR-0034 §5 y §8

## Contexto
ADR-0034 §5 pide la guarda de `Read` como "subcomando del mismo ejecutable estático que usa el PEP dentro del sandbox", sin python ni `cat`, con stdin con timeout y sin depender de `PATH` ni `HOME` (L-210). Ese ejecutable no existía: el único hook era el script de RTK (ADR-0029). Había que decidir cómo llega un binario estático a la imagen sin tocar `infra/versions.toml` (invariante 7) y qué hace exactamente la guarda.

## Decisión

### 1. `ak-sandbox-hook`, solo `std`
- Fuente única: `infra/sandbox/hook/ak-sandbox-hook.rs`. Sin dependencias, con un parser JSON mínimo propio.
- La imagen lo compila en la etapa `hook` del `Dockerfile` con el `rustc` de Debian. El snapshot que fija el digest de la base fija también al compilador, así que no hace falta ni crates.io ni una versión nueva en `versions.toml`. Se enlaza estático (`+crt-static`), se instala en `/usr/local/bin/ak-sandbox-hook` y `sandbox-verify` incluye su sha256.
- En el host es el `[[bin]]` `ak-sandbox-hook` de `ak-supervisor`, el mismo archivo, para los tests.
- Subcomandos: `read-guard --max-lines <n>` y `version`. Un error de uso sale con 2, que la CLI trata como bloqueo.

### 2. Qué decide la guarda
- Las líneas efectivas de la lectura son `min(limit, líneas desde offset)`; sin `offset` se cuenta desde la línea 1. Si superan `max_read_lines`, el hook deniega con `permissionDecision: "deny"` y un motivo que empieza con `ak-read-guard:` e incluye las líneas, los bytes, un `offset`/`limit` sugerido y `rg -n`.
- Si trae un `limit` menor o igual al tope, la lectura pasa sin abrir el archivo.
- Las imágenes, los PDF y los notebooks (`png`, `jpg`, `jpeg`, `gif`, `webp`, `bmp`, `pdf`, `ipynb`) quedan exentos: `Read` no los devuelve por líneas.
- **Falla cerrado.** Se deniega en cualquiera de estos casos:
  - stdin no trae un JSON completo en 2 s;
  - el JSON es inválido o supera 1 MiB;
  - el archivo no existe o no es regular (un FIFO colgaría al hook);
  - pasaron 5 s sin decisión (hay un watchdog).
- Termina en cuanto parsea el objeto JSON, sin esperar EOF. No lee el entorno.
- Rol: `max_read_lines` en el TOML del rol, 400 por defecto (`ak_drivers::DEFAULT_MAX_READ_LINES`). Con `0` la guarda se apaga, para el experimento on/off de E13-S2.

### 3. Dónde corre y cómo se mide
- Solo en `AK_SANDBOX=docker`, igual que RTK. El worker agrega `{"matcher":"Read"}` a `hooks.PreToolUse` de `input/settings.json` con `ak_supervisor::read_guard::add_to_settings`, después del hook de Bash.
- La CLI trata como no bloqueante un hook que no existe. Por eso `DockerLauncher::check` corre `ak-sandbox-hook version` en una sonda al arrancar, y el worker no arranca con una imagen vieja.
- `read_guard_blocks_total{role}` se cuenta desde el stream, no desde el hook: el agente puede escribir en todo lo que el hook puede escribir. Cuenta un `tool_result` con `is_error` de un `tool_use` de `Read` cuyo texto lleva el marcador, una vez por `tool_use` (`RunUsage::read_guard_blocks`).

### 4. Red del sandbox (ADR-0034 §8)
`DockerLauncher::check`, con una red distinta de `none`, lista los contenedores conectados, también los detenidos (`docker ps -a --filter network=<red>`: `network inspect` solo ve los que corren, y uno detenido con `--restart` entraría después; QA). Solo admite dos:
- el del host de `AK_SANDBOX_PROXY`;
- los `ak-run-*` cuya etiqueta `ak.owner` es la del worker.

Con cualquier otro, incluido un `ak-run-*` de otro dueño, el worker no arranca, y el error nombra cada contenedor ajeno y cómo desconectarlo.

## Combinación con E6-S5 (PEP como hook, en paralelo)
- El PEP entra como **otro subcomando** de `ak-sandbox-hook` (p. ej. `pep`) o como otro comando en `hooks.PreToolUse`. En los dos casos se agrega su entrada con su propio `matcher` sobre los settings que ya arman RTK y la guarda, sin reemplazarlos: `add_to_settings` solo hace `push`.
- Si E6-S5 necesita dependencias (Cedar), no entran en este binario solo `std`. Pasa a ser un segundo ejecutable o una etapa propia. Esa decisión es de E6-S5.
- Conflictos esperables al mergear:
  - el bloque de settings en `ak-worker/src/lib.rs` (`prepare_request`);
  - `infra/sandbox/Dockerfile`, donde la etapa `hook` va antes de la final;
  - el comentario de escenarios de `fake-claude`.

## Consecuencias
- `ak-sandbox:dev` hay que reconstruirla (`just sandbox-build`). Si no, el worker en docker no arranca, con un mensaje que lo dice.
- `just sandbox-test-image` toma la base de `AK_SANDBOX_BASE_IMAGE` (por defecto `ak-sandbox:dev`), para que un agente que toca `infra/sandbox` no pise la imagen de otro.
- En modo `host` no hay guarda. Sigue igual que con RTK (H5).

## Nota de aclaración: la guarda de `Read` no es una barrera de seguridad (H15, 2026-12-27)

De acuerdo con `docs/status/revision-humana.md:412-418` (H15, documentado en RH-30), `ak-sandbox-hook read-guard` es únicamente una **guarda de ahorro de tokens y presupuesto de contexto**, **no** una barrera de seguridad:

- Solo intercepta la herramienta `Read`. Un agente con acceso a `Bash` puede leer los mismos archivos o más líneas con `cat`, `sed`, `head` o un script (como además se observó en la primera auditoría real, H48 en `docs/status/revision-humana.md:125`).
- No impide ni pretende impedir el acceso a secretos, variables de entorno ni `/proc/<pid>/*`.

La barrera real que protege el token de la suscripción dentro del sandbox está definida en **ADR-0078** (`docs/adr/0078-token-de-la-suscripcion-fuera-del-alcance-de-las-herramientas.md`): entrega del token por `socketpair` en el descriptor de archivo 3 (`CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR=3`, fuera del entorno de la CLI y sus herramientas) combinada con el binario `/usr/local/bin/claude` no legible por `agent` (`0711 root:root` y `--ulimit core=0` con `fs.suid_dumpable = 0`, que cierra `/proc/<pid>/{mem,environ,fd,maps}` a nivel del kernel).
