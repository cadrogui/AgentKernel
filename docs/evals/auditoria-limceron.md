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

### No verificado todavía

- Subagentes (H28) y modelo auxiliar (H2): la corrida no lanzó ninguno (`subagent_stats.spawned = 0`).
