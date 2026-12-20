# C-07 · Propuesta de selección de hallazgos para el set del baseline

Estado: **aplicada el 2026-12-20**. Los 30 candidatos se convirtieron en casos de `evals/issues-limceron/` (lotes C-07a, C-07b y C-07c), todos confirmados sobre el commit base; ninguno se reemplazó. Mikel puede pedir cambios: los casos son archivos. Queda pendiente su confirmación de la licencia (H52 de `docs/status/revision-humana.md`). Lo que sigue es la propuesta original. El plan (`docs/status/plan-2026-12-17.md`, C-07) pide elegir 20–30 hallazgos de la auditoría de Limceron y escribirlos como casos en `evals/issues-limceron/` con su `verify_cmd`. Ese set es el del baseline (H1) y el de los experimentos de la etapa 5.

Origen: los 110 hallazgos de C-06 (`docs/evals/auditoria-limceron.md`). Los entregables completos están en las ramas `ak/issue-<id>` del espejo local.

## Criterios

1. **Evidencia.** Primero los que el auditor reprodujo ejecutando; después los que traen un comando de verificación; los que salen solo de leer el código entran marcados "confirmar antes".
2. **Tamaño.** El arreglo cabe en una corrida del rol `dev` (30 turnos): uno a tres archivos, sin rediseños.
3. **Verificable en el sandbox.** La comprobación corre con lo que trae la imagen (`cc`, `make`, `git`; sin `python3`, sin herramientas de WASM, sin red), falla antes del arreglo y pasa después.
4. **Variedad.** Las cinco áreas, las cuatro severidades y tres niveles de dificultad, para que el set no mida una sola clase de tarea.
5. **Sin duplicados.** De los defectos que aparecen en dos áreas se toma uno.

## Un condicionante

El build por defecto de Limceron no compila en el sandbox (gcc 14 con `-Werror` y `-std=c99`; hallazgo TB-001). Por eso un `verify_cmd` no puede ser `make test` a secas: mientras TB-001 no esté arreglado en la rama base, todo caso fallaría por el build y no por su defecto. Cada caso lleva su propia comprobación (un programa de prueba chico compilado con `cc` contra los `.c` que toca, o `make` con `CFLAGS` explícitas). TB-001 queda como caso propio.

## Los 30 candidatos

Prefijos: TB tests y build, CF compilador (análisis), CB compilador (generación de código), RT runtime, SG seguridad. "Verificación" dice cómo se comprobaría: `comando` (un comando de shell sobre el repo), `driver` (un programa de prueba chico), `test nuevo` (un test agregado a la suite) o `lectura` (difícil de probar de forma automática).

| # | Caso | Severidad | Lugar | Hallazgo | Dificultad | Verificación | Nota |
|---|---|---|---|---|---|---|---|
| 1 | TB-001 | high | `Makefile:7` | El build por defecto falla con gcc 14: -Werror con -std=c99 -pedantic rompe varias unidades | media | comando | Caso base: sin esto `make test` no compila en el sandbox |
| 2 | TB-002 | high | `Makefile:157` | `make test` ejecuta test-stage0 antes de construir build/limceron-stage0 y 2 tests fallan en limpio | baja | comando |  |
| 3 | TB-008 | low | `Makefile:364` | El Makefile contiene una ruta absoluta de la máquina de un desarrollador (poc-wasm) | baja | comando | El más fácil del set |
| 4 | TB-012 | medium | `Makefile:290` | stage2-build y los scripts de bootstrap degradan fallos a SKIP o `\|\| true` y devuelven éxito | media | comando |  |
| 5 | TB-013 | medium | `test/test_ir.c:2196` | ir_compile_pipeline solo ensambla bajo aarch64 e ignora el fallo de `cc` (sin ASSERT sobre rc) | baja | test nuevo |  |
| 6 | CF-001 | high | `src/lexer.c:137` | format_diagnostic desborda tmp[2048] con líneas de fuente largas (snprintf con tamaño negativo) | baja | driver | Reproducido por el auditor |
| 7 | CF-002 | high | `src/parser.c:329` | El parser no limita la profundidad de recursión: anidamiento profundo provoca desbordamiento de pila | media | driver | Reproducido por el auditor |
| 8 | CF-003 | high | `src/lexer.c:52` | La tabla de internado (65536 entradas) mata el proceso con exit(1) ante fuentes con muchos identificadores distintos | media | driver | Reproducido por el auditor |
| 9 | CF-005 | high | `src/typecheck.c:5572` | typecheck_program calcula los errores 'enforced' restando conteos de reporter: se pierden errores al saturar MAX_ERRORS y los warnings no advisory cuentan como error | media | test nuevo |  |
| 10 | CF-006 | medium | `src/main.c:658` | El comando de emisión de C ignora el resultado de typecheck_program y omite los chequeos de seguridad | baja | comando |  |
| 11 | CF-008 | medium | `src/main.c:307` | Un import con errores de parseo se descarta con solo un mensaje y la compilación continúa con éxito | baja | comando |  |
| 12 | CF-010 | medium | `src/lsp.c:159` | lsp_read_message confunde mensajes inválidos o demasiado grandes con EOF y el servidor LSP termina | media | driver |  |
| 13 | CF-013 | low | `src/typecheck.c:4014` | build_access_policies usa 'port' sin inicializar cuando la regla de endpoint no tiene nombre | baja | comando | Es el aviso que rompe el build por defecto |
| 14 | CF-015 | medium | `src/lexer.c:796` | El lexer trunca en silencio los literales de cadena mayores de 8191 bytes | baja | driver |  |
| 15 | CF-021 | low | `src/typecheck.c:3904` | glob_match tiene backtracking exponencial con varios '*' en patrones de capability | media | driver |  |
| 16 | CB-001 | high | `src/codegen.c:339` | cg_fmt/cg_line copian n bytes de un buffer de 4096 cuando vsnprintf trunca (sobrelectura) | baja | driver | Sin reproducir: confirmar antes |
| 17 | CB-008 | medium | `src/ir_emit_arm64.c:374` | arm64: alloca_offset_for usa -128 como centinela de 'no encontrado', que es un offset valido | baja | test nuevo | Sin reproducir: confirmar antes |
| 18 | CB-012 | medium | `src/ir_gen.c:520` | ir_gen: scope_push/loop_push ignoran el exceso de profundidad pero los pop siempre desapilan (desbalance) | baja | test nuevo | Sin reproducir: confirmar antes |
| 19 | CB-017 | medium | `src/wit_emit.c:191` | wit_emit: tipos enteros estrechos (u8, i8, u16, i16, usize) se degradan silenciosamente a string | baja | test nuevo | Sin reproducir: confirmar antes |
| 20 | RT-001 | critical | `runtime/json.c:440` | El parser JSON recursa sin límite de profundidad: entrada anidada provoca desbordamiento de pila | media | driver | Crítico, reproducido por el auditor |
| 21 | RT-009 | high | `runtime/a2a.c:115` | a2a_build_headers: el retorno de snprintf se acumula sin acotar y provoca escritura fuera de límites | baja | driver | Mismo defecto que SG H-007 |
| 22 | RT-016 | medium | `runtime/memory.c:517` | lcn_memory_search: el patrón p = realloc(p) pierde todos los resultados cargados si realloc falla | baja | lectura | Difícil de probar sin inyectar fallas de memoria |
| 23 | RT-017 | high | `runtime/memory.c:641` | lcn_memory_compact borra entradas antes de insertar el resumen y sin transacción: un fallo pierde datos | media | driver | Necesita sqlite del repo |
| 24 | RT-027 | medium | `runtime/json.c:782` | El serializador JSON tiene UB con valores fuera de rango y emite nan/inf (JSON inválido) | baja | driver |  |
| 25 | SG-001 | critical | `runtime/httpd.c:626` | Desborde de heap al registrar rutas en httpd: el arreglo se reserva para 8 pero se permiten 32 | baja | driver | Crítico |
| 26 | SG-002 | critical | `runtime/access_control.c:273` | lcn_exec_checked solo valida la primera palabra y luego ejecuta todo el comando con system(): la política de binarios se salta con ';', '&&', '$()' | media | driver | Crítico |
| 27 | SG-004 | high | `runtime/access_control.c:285` | Las reglas de ruta de archivos se evalúan sobre la cadena sin normalizar: '..' y enlaces simbólicos saltan la política | media | driver |  |
| 28 | SG-005 | critical | `src/package.c:641` | Inyección de comandos en la instalación de paquetes: git_url, rev y path de limceron.toml se interpolan en system() | alta | driver | Crítico; el arreglo cambia cómo se invoca git |
| 29 | SG-006 | high | `src/package.c:801` | lcn_package_serialize y lcn_lock_serialize avanzan con el retorno de snprintf sin acotar: escritura fuera de límites en buffers de pila | baja | driver |  |
| 30 | SG-019 | high | `src/main.c:1139` | cmd_run y doctor usan archivos temporales predecibles en /tmp (/tmp/lcn_run_<pid>) y luego los ejecutan o compilan | media | comando |  |

Reparto: 4 `critical`, 12 `high`, 11 `medium`, 3 `low`. Por área: 5 de tests y build, 10 de análisis, 4 de generación de código, 5 de runtime, 6 de seguridad.

## Lo que quedaba por decidir (resuelto al escribir los casos)

Los cuatro de generación de código se reprodujeron y entraron. RT-016 entró con un asignador interpuesto y LeakSanitizer. SG-005 entró acotado a rechazar metacaracteres de shell sin ejecutar nada. La licencia sigue pendiente de Mikel.

- **Los cuatro de generación de código (CB)** salen de un área que no ejecutó nada. Al escribir el caso hay que confirmar el defecto con una reproducción; el que no se confirme se reemplaza.
- **RT-016** (pérdida de resultados si falla `realloc`) no tiene una verificación automática razonable sin inyectar fallas de memoria. Candidato a salir.
- **SG-005** (inyección de comandos al instalar paquetes) es el más grande: el arreglo cambia cómo se invoca `git`. Sirve como caso difícil; si resulta demasiado para una corrida, sale.
- **Licencia y procedencia de los casos.** Cada caso de evals exige `[provenance]` con fuente, autor y licencia. Los casos derivan de un repo de Mikel (Limceron, licencias MIT y Apache-2.0 en el árbol); la licencia de los casos la confirma él.
