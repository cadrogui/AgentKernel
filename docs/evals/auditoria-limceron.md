# Auditoría real de Limceron (C-06)

Corridas del rol `auditor` con la CLI real sobre `limceron-lang/limceron`, un issue por área y de a una corrida. Opera el coordinador. Nada se publica: el resultado queda en el espejo local (`~/ak-repos`). Entorno: Postgres propio `ak-smoke` (puerto 5544), sandbox docker con la imagen `ak-sandbox:dev`, red `ak-sandbox` con salida solo a `api.anthropic.com`.

## Área "tests y build", primera corrida (2026-12-20)

La corrida trabajó 74 segundos y quedó cortada antes de escribir los entregables: el PEP pidió aprobación humana por el comando con el que el agente intentaba generar `hallazgos.json`. El issue está en `waiting_approval`.

| Dato | Valor |
|---|---|
| Issue | `1e6fa4d6-039d-4d86-8a2c-77b0d75d5619`, "Auditoría de Limceron: tests y build", rol `auditor`, 2 intentos como máximo |
| Corrida | `8c55dcb2-206a-4e66-a790-eb90bc6ce00d`, `fresh`, resultado `awaiting_approval` |
| `main` de AgentKernel | `296ef0f`; política con digest `cf65af7d…` (incluye `allow-r2-unknown-auditor-nonprod`) |
| CLI y modelo | 2.1.292, `claude-sonnet-5-5`, perfil `auditor-subscription` |
| Turnos | 12 según el worker (14 según la CLI), 73,8 s de reloj, 66,7 s de API |
| Tokens | entrada 24, escritura de cache 43.080 (TTL 1 h), lectura de cache 301.898, salida 8.758 |
| Primer turno | escribió 8.300 tokens de prefijo (tope 15.000) |
| Ledger | 1 asiento, 160.164 tokens ponderados, costo 0 (suscripción), precios `f9a3277` |
| Costo de lista que informa la CLI | 0,32 USD (solo referencia) |
| RTK | 27 comandos, 51,5 % de ahorro (unos 6.000 tokens; 23.860 bytes en el ledger) |
| Cuota | ventana de 7 días, `allowed`, 16 % usado al empezar |
| PEP | 13 decisiones, todas de `Bash`: 4 R0 `allow`, 8 R2 `unknown` `allow` por la regla nueva, 1 R3 `approval_required` |
| Guardado | rama `ak/issue-1e6fa4d6…` en el espejo, commit `ca60296` (el de la base: el árbol no cambió) |
| Token en el log del worker | 0 apariciones |

### Qué hizo el agente

1. Miró el árbol, el `Makefile` y los tamaños de los tests.
2. Copió el repo a `/tmp/w` y corrió `make test`: falla con las banderas por defecto en GCC 14.2 (`-Werror` con una variable asignada y no usada y otra posiblemente sin inicializar en `src/typecheck.c`).
3. Probó con `-w` y encontró el segundo problema: `-std=c99` estricto sin macros de prueba de características (`readlink`, `PATH_MAX`, `realpath`, `getaddrinfo`).
4. Con `CFLAGS="-std=c99 -O1 -w -D_GNU_SOURCE"` compiló y corrió los tres binarios de test: 481, 121 y 16 `PASS`, salida 0.
5. Leyó `test/test.h`, los scripts de `stage1/` y `test/wasm/` con `sed` y `grep`.
6. Armó doce hallazgos y trató de escribir `hallazgos.json` con un script de Python pasado por here-doc a `Bash`. Ahí se cortó.

El hallazgo que se esperaba (la suite no compila en Linux con GCC 14) apareció como H-001, con comando y diagnóstico exactos.

### Por qué se cortó

El octavo hallazgo cita una línea de los tests de Limceron que llama a `system()` con un borrado recursivo. Ese texto viajaba dentro del comando de `Bash`, y el clasificador trata el cuerpo de un here-doc como texto opaco: si contiene un patrón R3 (`R3_PATTERNS` en `crates/policy/src/rules.rs`), la llamada entera es R3 `data_destruction`. Es el comportamiento diseñado (ante la duda, hacia arriba), no un defecto del PEP.

Comprobado después con el PDP local: el mismo texto escrito con `Write` en `/workspace/hallazgos.json` o `/workspace/AUDITORIA.md` es R1 `allow`. El contenido de un `Write` no se clasifica; el de un comando, sí.

### Lo que la corrida comprobó

| Punto | Resultado |
|---|---|
| Espejo y clon del repo real | Funciona: `/workspace` nació como clon de Limceron en la rama del issue |
| Regla `allow-r2-unknown-auditor-nonprod` con el PEP real | Funciona: ocho `allow` de R2 `unknown` (`make`, binarios bajo `/tmp`, comandos compuestos) |
| Compilar y correr la suite bajo `/tmp` como `agent` | Funciona |
| Lectura de la utilización de la cuota (T-C05a) | Funciona: `provider_quota.utilization = 0,16` |
| Saga R3 con la CLI real | Funciona hasta el pedido: `approval.requested`, issue en `waiting_approval`, corrida cerrada con handoff |
| Guardado de la rama al cerrar | Funciona; sin foto porque el árbol no cambió |
| RTK con la CLI real | Funciona: 27 comandos filtrados |

### Diferencias con lo esperado

1. **Los entregables por `Bash`.** El charter dice qué archivos crear pero no con qué herramienta. El agente eligió un script con here-doc; además la imagen no trae `python3`, así que habría fallado igual. Corrección: el charter y el cuerpo de cada issue piden escribir los entregables con `Write` (T-10d).
2. **Las skills se leyeron con `cat`.** El charter pide cargarlas con `Read`; el agente hizo `cat /ak/skills/test-strategy.md /ak/skills/tech-debt.md | head -80`. Dos efectos: leyó solo las primeras 80 líneas del conjunto y `run_skill_loads` quedó en 0, porque el worker solo registra los `Read`. La medición de uso de skills (ADR-0065) subestima cuando el agente lee por `Bash`.
3. **No usó `Read`, `Grep` ni `Glob`.** Todo fue `Bash` (`cat`, `sed -n`, `grep`). Fue barato en turnos (varios comandos por llamada) y RTK recortó la salida, pero la guarda de `Read` no intervino nunca y el `Makefile` entró entero al contexto.
4. **Turnos.** El worker contó 12 y la CLI 14. Sin efecto práctico; queda anotado.

## Área "tests y build", segunda corrida (2026-12-20)

Entre las dos corridas entró T-10d (charter: entregables con `Write`, compilar en una copia bajo `/tmp` sin borrar, skills con `Read`). La aprobación de la primera venció a la hora (`approval.expired`, issue `blocked` con `approval_denied`), el coordinador reabrió el issue con un comentario (`akctl issue reopen --comment`) y corrió el worker con tope 2.

La corrida duró 11 segundos y se cortó igual, por otro R3: el agente copió el repo a `/tmp/aud/r` y, en el mismo comando, borró de forma recursiva el `.git` de esa copia antes de compilar.

| Dato | Valor |
|---|---|
| Corrida | `ff7da7c4-7ee6-4f3a-a93b-5c74f5b97070`, `fresh`, motivo del reencolado "reapertura por un humano", resultado `awaiting_approval` |
| `main` de AgentKernel | `c42f04b` (con T-10d) |
| Turnos | 4 según el worker (10 según la CLI), 10,8 s |
| Tokens | entrada 8, escritura de cache 32.067, lectura de cache 48.848, salida 1.285 |
| Primer turno | escribió 9.805 tokens de prefijo y leyó 0: el charter cambió, así que el prefijo de la primera corrida no sirvió |
| Ledger | 75.452 tokens ponderados; costo de lista 0,15 USD |
| RTK | 9 comandos, 75,8 % de ahorro |
| Cuota | 17 % de la ventana de 7 días |
| PEP | 9 decisiones: 6 `Read` R0, 1 `Bash` R0, 1 `Bash` R2 `allow`, 1 `Bash` R3 `approval_required` |
| Skills | `run_skill_loads` registró `test-strategy` y `tech-debt`, leídas completas con `Read` |
| Guarda de `Read` | intervino una vez (`Makefile`, 432 líneas, tope 400); el agente releyó por tramos |

### Qué mejoró con T-10d

- Las skills se cargaron con `Read`, completas, y quedaron registradas.
- El agente usó `Read` para los archivos del repo y la guarda de lectura funcionó como se diseñó.

### Qué no alcanzó

El charter y el cuerpo del issue prohíben los borrados recursivos y el agente hizo uno igual, sobre su copia descartable. La instrucción en el prompt no es una barrera: mientras un R3 del `auditor` termine la corrida y espere una hora a un humano, cualquier desliz del modelo cuesta la corrida entera.

### Dos huecos de la plataforma que aparecieron

1. **El comentario de la reapertura no llegó al agente.** `reopen_issue_with_key` guarda el comentario, pero el worker solo lo pone en L2 cuando el issue tenía una pregunta `AK-NEEDS-HUMAN` pendiente (`HumanExchange`). En una reapertura tras `approval_denied` el L2 dice "reapertura por un humano" y nada más (H49).
2. **El handoff de un corte R3 sobrevive a la denegación.** Tras vencer la aprobación, el L2 del wake siguiente todavía trae `next_step: "si un humano la aprueba, repetir exactamente la misma acción"`. Después de un rechazo o un vencimiento debería decir que la acción no se aprobó (H50).

## Área "tests y build", tercera corrida (2026-12-20): entregada

Entre la segunda y la tercera entró T-10e: para el rol `auditor` todo R3 es `deny` directo (`r3-denied-auditor`), así que un R3 ya no termina la corrida. La decisión se tomó con una segunda mirada de Gemini Carbon; detalle en `docs/status/revision-humana.md` (H51). La aprobación pendiente venció, el issue se reabrió y el worker corrió con tope 3.

El issue quedó en `done` con una sola corrida de 2 minutos 40 segundos. Los dos verificadores pasaron.

| Dato | Valor |
|---|---|
| Corrida | `d7bab07d-bf14-4177-a195-5a4f139441b7`, `fresh`, resultado `completed`, estado declarado `done_with_concerns` |
| `main` de AgentKernel | `67c1d1f` (con T-10e) |
| Turnos | 20 según el worker (27 según la CLI), 158 s |
| Tokens | entrada 40, escritura de cache 67.811, lectura de cache 769.440, salida 22.464 |
| Ledger | 324.926 tokens ponderados; costo de lista 0,65 USD |
| RTK | 37 comandos, 58,9 % de ahorro |
| Cuota | 18 % de la ventana de 7 días |
| Herramientas | 17 `Bash`, 6 `Read`, 3 `Write` |
| PEP | 26 decisiones, todas `allow`: 13 R0, 4 R1 (los `Write` y el commit), 9 R2 `unknown`. Ningún R3 |
| Guarda de `Read` | intervino una vez (`Makefile`); el agente releyó por tramos |
| Skills | `test-strategy` y `tech-debt`, con `Read`, registradas |
| Entrega | `AUDITORIA.md` (32 líneas) y `hallazgos.json` (13 hallazgos) escritos con `Write` |
| Commit del agente | `2c84c14` en `ak/issue-1e6fa4d6…` del espejo, autor y committer `AgentKernel (auditor) <auditor@agents.agentkernel.local>` |
| Verificador `hallazgos` | pasó: 13 hallazgos (4 `high`, 8 `medium`, 1 `low`; 9 `tests`, 4 `tech_debt`) |
| Verificador `solo-entregables` | pasó: 2 archivos, 219 líneas, 17.960 bytes respecto de `main` (`ca60296`) |

### Los hallazgos

| Id | Severidad | Lugar | Hallazgo |
|---|---|---|---|
| H-001 | high | `Makefile:7` | El build por defecto falla con gcc 14 (`-Werror` con `-std=c99 -pedantic`) |
| H-002 | high | `Makefile:157` | `make test` corre `test-stage0` antes de construir `build/limceron-stage0`; dos tests fallan en limpio |
| H-003 | high | `Makefile:162` | Los módulos de `runtime/` no tienen ningún test enlazado |
| H-004 | high | `test/test_runner.c:2633` | Los tests del generador de C comparan subcadenas; nunca compilan ni ejecutan el C generado |
| H-005 | medium | `Makefile:157` | `test-stage1`, `test-parity`, `test-bootstrap` y la suite WASM están fuera de `make test` |
| H-006 | medium | `test/wasm/run_wasm_tests.sh:102` | El harness WASM cuenta como PASS los diffs contra golden y las ejecuciones fallidas |
| H-007 | medium | `Makefile:140` | Dependencias de cabeceras incompletas: editar otros `.h` no recompila |
| H-008 | low | `Makefile:364` | Ruta absoluta de la máquina de un desarrollador |
| H-009 | medium | `Makefile:346` | `make clean` y varios targets usan comodines y rutas fijas compartidas en `/tmp` |
| H-010 | medium | `test/test_runner.c:8123` | Rutas fijas en `/tmp` y borrados por `system()` sin mirar el resultado |
| H-011 | medium | `test/test.h:53` | Sin target con sanitizers; los `ASSERT` salen del test sin liberar recursos |
| H-012 | medium | `Makefile:290` | `stage2-build` y los scripts de bootstrap degradan fallos a SKIP o `|| true` |
| H-013 | medium | `test/test_ir.c:2196` | `ir_compile_pipeline` solo ensambla en aarch64 e ignora el fallo de `cc` |

Todos traen `verify_cmd`. Los entregables están en la rama del issue del espejo; nada se publicó.

Lo que el agente declaró sin revisar: no corrió `test-stage1`, `test-parity`, `test-bootstrap` ni la suite WASM (los revisó leyendo), y `test_runner.c` (9.024 líneas) y `test_ir.c` los miró por muestreo.

### Costo del área completa

Tres corridas: 160.164 + 75.452 + 324.926 = 560.542 tokens ponderados, y la cuota semanal pasó de 16 % a 18 %. Las dos primeras (42 % del gasto) se perdieron por los cortes R3.

## Área "compilador, análisis" (2026-12-20): entregada a la primera

Issue `0164bdd8-6b05-49a9-a47b-5bd45cfc71be`, alcance: `lexer.c`, `parser.c`, `typecheck.c`, `l9_infer.c`, `arena.c`, `main.c`, `lsp.c`, `markdown.c` e `include/lcn.h`. Quedó en `done` con una corrida de 4 minutos 54 segundos.

| Dato | Valor |
|---|---|
| Corrida | `db9e4fef-8d67-4aeb-88bd-0da00ef7fdc2`, resultado `completed`, estado declarado `done_with_concerns` |
| Turnos | 48 según el worker (tope del rol: 60) |
| Tokens | entrada 96, escritura de cache 109.404, lectura de cache 3.118.094, salida 33.035 |
| Ledger | 695.888 tokens ponderados |
| Cuota | 18 % de la ventana de 7 días |
| PEP | 78 decisiones, todas `allow`: 40 `Read`, 21 `Grep`, 13 `Bash`, 4 `Write`. Ningún R3 ni denegación |
| Skills | `code-review` y `architecture-review`, con `Read`, registradas |
| Commit del agente | `c2f188e` en `ak/issue-0164bdd8…`, identidad `AgentKernel (auditor)` |
| Verificadores | `hallazgos` pasó con 21 hallazgos (6 `high`, 10 `medium`, 5 `low`; 16 `correctness`, 4 `architecture`, 1 `security`); `solo-entregables` pasó |

El agente reprodujo tres de los hallazgos altos con programas propios compilados bajo `/tmp`: 200.000 paréntesis anidados tumban el parser por desbordamiento de pila (H-002), 70.000 identificadores distintos cortan el proceso con `exit(1)` (H-003) y una línea de 200.000 bytes desborda un buffer de la pila en `format_diagnostic` (H-001). Probó además 24 entradas truncadas o malformadas cortas sin encontrar caídas.

| Id | Severidad | Lugar | Hallazgo |
|---|---|---|---|
| H-001 | high | `src/lexer.c:137` | `format_diagnostic` desborda `tmp[2048]` con líneas largas |
| H-002 | high | `src/parser.c:329` | El parser no limita la profundidad de recursión |
| H-003 | high | `src/lexer.c:52` | La tabla de internado (65.536 entradas) corta el proceso con `exit(1)` |
| H-004 | high | `src/arena.c:25` | Arenas de tamaño fijo con `exit(1)`; el tope de fuente (64 MB) supera la arena de fuentes (16 MB) |
| H-005 | high | `src/typecheck.c:5572` | Los errores exigibles se calculan restando contadores: se pierden al saturar el máximo |
| H-009 | high | `src/markdown.c:1731` | `md_parse_prompt` trunca en silencio el system prompt a 1 KiB |
| H-006 | medium | `src/main.c:658` | La emisión de C ignora el resultado del chequeo de tipos |
| H-007 | medium | `src/main.c:146` | El registro de imports deja de anotar tras 64 archivos: se pierde la detección de ciclos |
| H-008 | medium | `src/main.c:307` | Un import con errores de parseo se descarta y la compilación sigue con éxito |
| H-010 | medium | `src/lsp.c:159` | Un mensaje inválido se toma como fin de entrada y el servidor LSP termina |
| H-011 | medium | `src/lsp.c:62` | El JSON del LSP se parsea por subcadenas, sin decodificar `\uXXXX` |
| H-012 | medium | `src/typecheck.c:3795` | El chequeo estático de IP privadas se evade con otras formas de host (`security`) |
| H-014 | medium | `src/typecheck.c:860` | Límites fijos aplicados en silencio en tipos y L9: falsos negativos |
| H-015 | medium | `src/lexer.c:796` | El lexer trunca en silencio los literales de más de 8.191 bytes |
| H-017 | medium | `src/lsp.c:415` | Búferes de 4 MB y 1 MB en la pila de los handlers del LSP |
| H-018 | medium | `src/l9_infer.c:25` | `typecheck.c` y `l9_infer.c` comparten la tabla de símbolos copiando el layout a mano |
| H-013 | low | `src/typecheck.c:4014` | `port` sin inicializar cuando la regla de endpoint no tiene nombre |
| H-016 | low | `src/main.c:32` | `read_source_file` no valida `fseek`/`ftell` ni lecturas cortas |
| H-019 | low | `src/typecheck.c:1329` | El contrato WIT se cachea en estado estático y la carga no se reintenta |
| H-020 | low | `include/lcn.h:273` | `StringIntern` de 512 KiB se devuelve por valor |
| H-021 | low | `src/typecheck.c:3904` | `glob_match` tiene backtracking exponencial con varios `*` |

Los 21 traen `verify_cmd`. H-013 coincide con el aviso de compilación que rompe el build por defecto (H-001 del área de tests y build): dos áreas llegaron al mismo defecto por caminos distintos.

Observación de costo: 3,1 millones de tokens leídos de cache en 48 turnos. Cada turno relee el contexto acumulado, así que un área con muchas lecturas cuesta más del doble que la de tests (695.888 contra 324.926 ponderados).

## Área "compilador, generación de código" (2026-12-20): entregada a la primera

Issue `898aa0ae-1b6d-4feb-82f0-5d833d00d252`, alcance: `ir_gen.c`, `codegen.c`, los emisores (`ir_emit_arm64.c`, `ir_emit_x86.c`, `ir_emit_wasm.c`), `wit_*.c` y `target.c`. Quedó en `done` con una corrida de 3 minutos 32 segundos.

| Dato | Valor |
|---|---|
| Corrida | `d70d5aed-e2d4-4ac2-aef1-f70b4a43334c`, resultado `completed`, estado declarado `done_with_concerns` |
| Turnos | 42 según el worker |
| Tokens | entrada 84, escritura de cache 95.966, lectura de cache 2.204.286, salida 26.263 |
| Ledger | 543.760 tokens ponderados |
| Cuota | 18 % de la ventana de 7 días |
| PEP | 45 decisiones, todas `allow`: 41 `Bash`, 2 `Read` (las skills), 2 `Write` |
| Commit del agente | `0bc6727` en `ak/issue-898aa0ae…`, identidad `AgentKernel (auditor)` |
| Verificadores | `hallazgos` pasó con 19 hallazgos (5 `high`, 12 `medium`, 2 `low`; 17 `correctness`, 1 `security`, 1 `architecture`); `solo-entregables` pasó |

| Id | Severidad | Lugar | Hallazgo |
|---|---|---|---|
| H-001 | high | `src/codegen.c:339` | `cg_fmt`/`cg_line` copian `n` bytes de un buffer de 4.096 cuando `vsnprintf` trunca (sobrelectura) |
| H-003 | high | `src/ir_emit_arm64.c:826` | arm64: spills y allocas con offsets negativos desde `x29 = sp`, debajo del marco |
| H-004 | high | `src/ir_emit_arm64.c:680` | arm64: `IR_CALL` no preserva valores vivos en `x9`–`x15` ni parámetros en `x0`–`x7` |
| H-005 | high | `src/ir_emit_x86.c:608` | arm64 y x86 emiten PHI como no-op y las operaciones de punto flotante como NOP, sin error |
| H-010 | high | `src/ir_emit_wasm.c:2555` | `run_wat2wasm` arma un comando de shell con rutas sin entrecomillar y usa un `.wat` predecible en `/tmp` (`security`) |
| H-002 | medium | `src/codegen.c:321` | `malloc`/`realloc` sin comprobar en el buffer de salida |
| H-006 | medium | `src/ir_emit_x86.c:720` | Etiquetas `.Lstr_N` duplicadas entre funciones; sección Mach-O fija en x86 |
| H-007 | medium | `src/ir_emit_arm64.c:901` | Literales de cadena volcados sin escapar en `.asciz` |
| H-008 | medium | `src/ir_emit_arm64.c:374` | `alloca_offset_for` usa −128 como centinela, que es un offset válido |
| H-009 | medium | `src/ir_emit_arm64.c:58` | Rangos vivos lineales que ignoran las aristas de retroceso de los bucles |
| H-011 | medium | `src/ir_emit_wasm.c:306` | WASM: al pasar 512 cadenas o 4.096 valores se pierden datos sin diagnóstico |
| H-012 | medium | `src/ir_gen.c:520` | `scope_push`/`loop_push` ignoran el exceso de profundidad pero los `pop` siempre desapilan |
| H-013 | medium | `src/ir_gen.c:259` | Llamadas y parámetros por encima de 16 se truncan en silencio |
| H-014 | medium | `src/ir_emit_wasm.c:2618` | Los errores de escritura de la salida no se comprueban |
| H-015 | medium | `src/codegen.c:524` | Registros fijos de `codegen.c` descartan entradas sin aviso |
| H-016 | medium | `src/ir_gen.c:2289` | `for-in` sobre algo que no es un rango emite el cuerpo una sola vez |
| H-017 | medium | `src/wit_emit.c:191` | `wit_emit` degrada en silencio los enteros estrechos a `string` |
| H-018 | low | `src/wit_load.c:197` | `wit_load` descarta lo que pasa los límites y su comentario dice que lo registra |
| H-019 | low | `src/ir_emit_wasm.c:2315` | Estado global estático en el emisor WASM y asignadores duplicados entre emisores |

Dos diferencias con el área anterior, las dos para tener en cuenta en C-07:

- **Ningún hallazgo trae `verify_cmd`** y el agente no compiló ni ejecutó nada: todo sale de leer el código. Los de arm64 (H-003, H-004) son afirmaciones fuertes sin reproducción; antes de volverlos casos del baseline hay que confirmarlos.
- **Volvió a leer por `Bash`**: 41 de 45 llamadas fueron `Bash` (`sed -n`, `grep`) y solo usó `Read` para las skills. El charter de T-10d corrigió la carga de skills, no la preferencia por `Bash` para el código (H48).

## Área "runtime" (2026-12-20): entregada a la primera

Issue `9fdec269-d7f7-4052-8797-9a32c39ff454`, alcance: `runtime/` sin `sqlite3.*` y sin los módulos de red y de control de acceso, que van en el área de seguridad. Quedó en `done` con una corrida de 5 minutos 51 segundos.

| Dato | Valor |
|---|---|
| Corrida | `a2570cc5-8def-4c61-bb1a-ab65b07eb81f`, resultado `completed`, estado declarado `done_with_concerns` |
| Turnos | 42 según el worker |
| Tokens | entrada 84, escritura de cache 188.204, lectura de cache 4.812.940, salida 44.517 |
| Ledger | 1.080.371 tokens ponderados: la corrida más cara hasta ahora |
| Cuota | 18 % de la ventana de 7 días (lectura al empezar la corrida) |
| PEP | 57 decisiones, todas `allow`: 31 `Read`, 24 `Bash`, 2 `Write` |
| Commit del agente | `04241d8` en `ak/issue-9fdec269…`, identidad `AgentKernel (auditor)` |
| Verificadores | `hallazgos` pasó con 35 hallazgos (1 `critical`, 7 `high`, 19 `medium`, 8 `low`); `solo-entregables` pasó |

Los de severidad crítica y alta:

| Id | Severidad | Lugar | Hallazgo |
|---|---|---|---|
| H-001 | critical | `runtime/json.c:440` | El parser JSON recursa sin límite de profundidad; reproducido bajo `/tmp` con 200.000 corchetes (SIGSEGV). Procesa respuestas de LLM, MCP, A2A y cuerpos HTTP |
| H-002 | high | `runtime/channel.c:124` | Canal sin búfer: con varios emisores se pierde un despertar y un emisor queda bloqueado |
| H-003 | high | `runtime/threads.c:268` | Thread pool: `spawn` concurrente con `shutdown` puede liberar un handle que el llamador espera |
| H-004 | high | `runtime/green_threads.c:348` | Si `pthread_create` falla, `lcn_green_await` hace `pthread_join` sobre un hilo inexistente |
| H-007 | high | `runtime/event.c:94` | Almacén de eventos y registro de agentes globales sin sincronización, usados desde hilos del pool |
| H-009 | high | `runtime/a2a.c:115` | `a2a_build_headers` acumula el retorno de `snprintf` sin acotar: escritura fuera de límites |
| H-017 | high | `runtime/memory.c:641` | `lcn_memory_compact` borra entradas antes de insertar el resumen y sin transacción |
| H-023 | high | `runtime/onnx_model.c:376` | ONNX: `lcn_model_predict` lee más floats de los que tiene el tensor de salida |

Los otros 27 (medios y bajos) cubren MCP, memoria y base de conocimiento, drivers de MySQL y PostgreSQL, JSON, utilidades de cadenas y la organización de las cabeceras; la lista completa está en `hallazgos.json` de la rama.

Para C-07: 6 de los 35 traen `verify_cmd`. Las tres carreras (H-002, H-003, H-007) se apoyan en análisis de secuencias, no en una reproducción; el agente lo dice en el informe. Declaró además qué rangos de `router.c`, `mesh.c`, `onnx_model.c` y `dashboard_api.c` no leyó.

## Área "seguridad" (2026-12-20): entregada a la primera

Issue `942e6539-8c78-4be0-a476-d786054cc467`, alcance: `runtime/httpd.c`, `http.c`, `access_control.c`, `capability_fence.c`, `entropy.c`, `src/security.c`, `src/package.c` y lo que en el resto del árbol toca red, procesos y archivos. Quedó en `done` con una corrida de 3 minutos 48 segundos.

| Dato | Valor |
|---|---|
| Corrida | `aaff211a-d27f-487a-bbc3-17c2ab207592`, resultado `completed`, estado declarado `done_with_concerns` |
| Turnos | 31 según el worker |
| Tokens | entrada 62, escritura de cache 154.295, lectura de cache 2.460.951, salida 28.494 |
| Ledger | 697.217 tokens ponderados |
| Cuota | 19 % de la ventana de 7 días |
| PEP | 43 decisiones, todas `allow`: 27 `Read`, 11 `Grep`, 3 `Bash`, 2 `Write`. Ningún R3: el agente no intentó leer archivos de secretos |
| Skills | `security-review`, con `Read`, registrada |
| Commit del agente | `4c7faa3` en `ak/issue-942e6539…`, identidad `AgentKernel (auditor)` |
| Verificadores | `hallazgos` pasó con 22 hallazgos (3 `critical`, 8 `high`, 10 `medium`, 1 `low`; 21 `security`, 1 `correctness`); `solo-entregables` pasó |

Los de severidad crítica y alta:

| Id | Severidad | Lugar | Hallazgo |
|---|---|---|---|
| H-001 | critical | `runtime/httpd.c:626` | Desborde de heap al registrar rutas: el arreglo se reserva para 8 y se permiten 32 |
| H-002 | critical | `runtime/access_control.c:273` | `lcn_exec_checked` valida solo la primera palabra y después ejecuta el comando entero con `system()`: la política de binarios se salta con `;`, `&&` o `$()` |
| H-005 | critical | `src/package.c:641` | Inyección de comandos al instalar paquetes: `git_url`, `rev` y `path` de `limceron.toml` se interpolan en `system()` |
| H-003 | high | `runtime/access_control.c:99` | El parser de URL de las políticas de red confunde `userinfo` con puerto y solo reconoce IP privadas en IPv4 decimal |
| H-004 | high | `runtime/access_control.c:285` | Las reglas de ruta se evalúan sin normalizar: `..` y los enlaces simbólicos saltan la política |
| H-006 | high | `src/package.c:801` | Los serializadores avanzan con el retorno de `snprintf` sin acotar: escritura fuera de límites en la pila |
| H-007 | high | `runtime/a2a.c:115` | Desborde de pila en `a2a_build_headers` (el mismo defecto que H-009 del runtime) |
| H-008 | high | `runtime/json.c:440` | Parser JSON sin límite de profundidad (el mismo defecto que H-001 del runtime) |
| H-010 | high | `runtime/http.c:95` | Las URL `https://` se envían en texto plano al puerto 443, con cabeceras `Authorization` y claves de API |
| H-012 | high | `runtime/httpd.c:676` | El dashboard escucha en `0.0.0.0`, sin autenticación y con CORS `*`, y expone endpoints de escritura |
| H-019 | high | `src/main.c:1139` | `cmd_run` y `doctor` usan archivos temporales predecibles en `/tmp` y después los ejecutan o compilan |

No compiló ni ejecutó nada: los 22 salen de leer el código. Ocho traen `verify_cmd`.

## Balance de C-06

Las cinco áreas quedaron entregadas el 2026-12-20, cada una en su rama `ak/issue-<id>` del espejo local, con los dos verificadores en verde. Nada se publicó.

| Área | Corridas | Hallazgos | critical | high | medium | low | Con `verify_cmd` | Tokens ponderados |
|---|---|---|---|---|---|---|---|---|
| Tests y build | 3 (dos cortadas por R3) | 13 | 0 | 4 | 8 | 1 | 13 | 560.542 |
| Compilador, análisis | 1 | 21 | 0 | 6 | 10 | 5 | 21 | 695.888 |
| Compilador, generación de código | 1 | 19 | 0 | 5 | 12 | 2 | 0 | 543.760 |
| Runtime | 1 | 35 | 1 | 7 | 19 | 8 | 6 | 1.080.371 |
| Seguridad | 1 | 22 | 3 | 8 | 10 | 1 | 8 | 697.217 |
| **Total** | **7** | **110** | **4** | **30** | **59** | **17** | **48** | **3.577.778** |

- **Cuota:** la ventana de 7 días pasó de 16 % a 19 % con las siete corridas. Costo 0 en el ledger (suscripción); 13,7 millones de tokens leídos de cache y 164.816 de salida.
- **Duplicados entre áreas:** el desborde de `a2a_build_headers` y la recursión sin límite del parser JSON aparecen en runtime y en seguridad; el `port` sin inicializar de `typecheck.c` aparece en análisis y es la causa del build roto del área de tests. Son 110 hallazgos y como mínimo 107 defectos distintos.
- **Calidad de la evidencia:** tests y build y análisis del compilador compilaron y reprodujeron; runtime reprodujo el crítico; generación de código y seguridad son solo lectura. Para C-07 conviene partir de los 48 que traen `verify_cmd` y de los reproducidos.
- **Lo que hubo que arreglar en la plataforma para llegar acá:** T-10c (permiso de R2 `unknown`), T-10d (charter) y T-10e (R3 como `deny`). Después de T-10e, cinco corridas seguidas terminaron en `done` sin intervención.
- **Huecos anotados para después:** H48 (lectura por `Bash`), H49 (comentario de reapertura), H50 (handoff tras una aprobación vencida).

### No verificado todavía

- Subagentes (H28) y modelo auxiliar (H2): ninguna corrida lanzó subagentes (`subagent_stats.spawned = 0`).
- Un `deny` de R3 con la CLI real (T-10e): desde que entró la regla, ninguna corrida intentó un R3. El camino está cubierto por los tests y por la consulta al PDP con los dos comandos reales que habían cortado las corridas.
- Un segundo intento tras un veredicto fallido: las dos áreas entregadas pasaron los verificadores a la primera.
