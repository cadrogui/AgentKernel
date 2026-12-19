---
name: security-review
description: Revisión de seguridad del código (categoría security): fronteras de confianza, buffers, enteros, rutas, comandos y secretos. Cargala al auditar seguridad.
license: Propietaria
source: propia (AgentKernel, T-10b)
---

# security-review

## Cuándo usarla

Cargá esta skill cuando el issue pida auditar seguridad, manejo de entradas no
confiables, parsers, archivos, ejecución de procesos, permisos o exposición de
secretos (`category = "security"`).

**Regla explícita de no explotación:** nunca escribas ni ejecutes exploits,
shellcode ni cargas dañinas. La evidencia es el análisis del código leído en
esta corrida y, como mucho, una entrada mínima e inofensiva que muestre el
fallo o la condición insegura sin dañar nada ni dejar archivos en el
repositorio.

## Procedimiento paso a paso

1. **Trazá las fronteras de confianza**: identificá con `Glob` y `Grep` todas
   las entradas externas del área: argumentos de línea de comandos (`argv`),
   variables de entorno (`getenv`), archivos de entrada, entrada estándar,
   sockets, analizadores léxicos y sintácticos, deserializadores y scripts.
2. **Buscá sumideros peligrosos con `Grep`**: buscá operaciones de copia de
   memoria/cadenas, formato de texto, asignación de memoria dependiente de
   entrada, apertura/creación de archivos y temporales, ejecución de
   subprocesos (`system`, `popen`, `exec*`), y patrones de secretos o
   credenciales embebidas.
3. **Seguí el flujo desde cada entrada hasta su sumidero**: leé por rangos
   cada función en la cadena y comprobá qué validaciones existen en la
   frontera (tipo, largo, rango, caracteres permitidos, profundidad máxima).
4. **Revisá aritmética de tamaños y límites de recursos**: verificá cada
   cálculo que determina cuánto espacio reservar o cuántos bytes copiar a
   partir de datos leídos del exterior, así como límites contra agotamiento de
   memoria o pila (recursión no acotada).
5. **Inspeccioná rutas, enlaces y temporales**: revisá cómo se construyen
   rutas a partir de entradas, si se impide path traversal (`..`, rutas
   absolutas), si se validan enlaces simbólicos y si los archivos temporales
   se crean de forma segura.
6. **Buscá secretos en el repositorio**: buscá con `Grep` claves privadas,
   tokens, contraseñas o credenciales hardcodeadas en código, tests o
   configuración. Si encontrás un secreto real, nunca copies su valor en el
   informe ni en `hallazgos.json`: citá solo archivo, línea y tipo de secreto.

## Lista de comprobación

- **Entradas no confiables y fronteras**: parsers, lexers, lectores de
  archivos o argumentos que asumen entrada bien formada sin validar límites,
  terminación ni profundidad de anidamiento.
- **Buffers y cadenas**: copias sin cota, escrituras fuera de límites en pila
  o heap, lecturas fuera de límites que exponen memoria o provocan caída.
- **Cadenas de formato**: pasar datos provenientes de entrada externa como
  primer argumento de funciones de formato.
- **Enteros usados como tamaños**: desborde en `count * size` o `len + 1`
  antes de reservar memoria, truncamiento de `size_t` a `int`/`uint32_t`, o
  valores negativos convertidos implícitamente a sin signo.
- **Rutas y archivos temporales**: concatenación directa de nombres de archivo
  sin rechazar `..` o `/`, creación predecible en `/tmp` sin exclusividad,
  condiciones TOCTOU entre verificar y abrir.
- **Ejecución de comandos**: invocación de shell con argumentos concatenados
  desde entrada externa o variables de entorno, permitiendo inyección de
  comandos o argumentos (por ejemplo, nombres que empiezan con `-`).
- **Agotamiento de recursos (DoS local)**: bucles o recursión sin cota
  manejados por entrada externa (archivos anidados, tokens repetidos,
  expansiones de macros o inclusiones cíclicas).
- **Secretos en el repositorio**: tokens, contraseñas o claves embebidas en
  código fuente, fixtures o scripts.

## Revisión específica para C

- **Funciones inseguras de cadenas y formato**: `gets`, `strcpy`, `strcat`,
  `sprintf`, `vsprintf`, `scanf("%s", ...)` sin ancho máximo;
  `printf(user_str)` o `fprintf(fp, user_str)` en lugar de
  `fputs`/`fprintf(fp, "%s", user_str)`.
- **Truncamiento silencioso en `snprintf`/`strncpy`**: `snprintf` devuelve la
  cantidad que *habría* escrito (no la escrita); usar ese retorno para avanzar
  un puntero de buffer sin acotar provoca escritura fuera de límites.
  `strncpy` no garantiza `'\0'` al final.
- **Desborde de enteros en asignaciones**: `malloc(n * sizeof(T))` o
  `malloc(len + header)` sin verificar desborde antes de multiplicar o sumar
  (usar verificación contra `SIZE_MAX` o `calloc` cuando corresponda).
- **Conversiones de signo**: leer un tamaño en `int` o `long`, comprobar solo
  `n < MAX` sin comprobar `n >= 0`, y pasarlo a `memcpy`/`malloc`/`read` donde
  un negativo se convierte en un `size_t` enorme.
- **Ejecución de comandos y temporales**: `system()` o `popen()` construidos
  con `snprintf` sobre rutas o argumentos externos; `mktemp`/`tmpnam` o
  `fopen("/tmp/fijo", "w")` en lugar de `mkstemp` con permisos restrictivos.
- **Pila y recursión en parsers/compiladores**: descenso recursivo sin
  contador de profundidad máxima (`max_depth`) ni límite de inclusiones, o
  VLAs (`char buf[n]`) y `alloca(n)` con `n` controlado por la entrada.

## Qué cuenta como hallazgo y qué no

**Cuenta como hallazgo:**
- Vulnerabilidad concreta y demostrable en código leído: desborde de buffer,
  cadena de formato controlada, integer overflow en tamaño de reserva,
  inyección de comando/argumento, path traversal, temporal inseguro, recursión
  sin cota en parser de entrada externa o secreto expuesto.
- Ausencia de validación en una frontera real de entrada externa.

**No cuenta como hallazgo:**
- Riesgos puramente teóricos sin camino desde una entrada alcanzable.
- Endurecimiento cosmético en funciones internas cuyos argumentos son
  constantes literales del propio programa.
- Reportes genéricos («C no es memory-safe») sin señalar una línea y falla
  concreta.

## Evidencia mínima exigible

- Archivo y línea exactos del sumidero y de la entrada que lo alcanza.
- Cadena de flujo de datos: de dónde viene el dato no confiable, qué
  validaciones faltan y qué condición concreta dispara la falla (por ejemplo,
  `len = SIZE_MAX` hace que `len + 1` desborde a `0`).
- Nunca incluyas exploits ni valores de secretos reales en `evidence` ni en
  `AUDITORIA.md`.

## Severidad en esta disciplina

- `critical`: escritura fuera de límites en pila o heap, uso tras liberar,
  cadena de formato controlada o inyección de comandos alcanzables desde
  entrada externa sin precondiciones raras; secreto real de producción en el
  repo.
- `high`: desborde de entero que lleva a reserva insuficiente y escritura
  fuera de límites, path traversal que permite leer o escribir fuera del
  directorio previsto, lectura fuera de límites explotable, temporal
  predecible en operación privilegiada o compartida.
- `medium`: denegación de servicio local por recursión sin cota o bucle
  infinito ante entrada malformada, truncamiento silencioso que altera rutas o
  decisiones de seguridad, inyección de opciones por nombres que empiezan con
  `-`.
- `low`: falta de defensa en profundidad en una frontera secundaria o
  validación redundante incompleta donde una capa previa ya mitiga el impacto
  principal.

## Cómo redactar el issue propuesto

- `title`: verbo en imperativo que describa la mitigación concreta y el sitio
  (por ejemplo: «Validar desborde de entero antes de reservar buffer en
  load_table»).
- `body`: explicá la superficie de entrada, la causa raíz, la corrección
  esperada en la frontera o función compartida y un criterio de aceptación con
  un caso de prueba mínimo e inofensivo (por ejemplo, entrada de borde que
  debe rechazarse limpiamente con error y pasar bajo ASan/UBSan).
- `verify_cmd`: incluilo si existe un comando de tests o sanitizer en el repo
  que valide la corrección; si no, omitilo.

## Errores frecuentes del auditor

- **Escribir o ejecutar exploits**: basta con demostrar el fallo en código o
  con una entrada mínima inofensiva; nunca construyas payloads de ataque.
- **Copiar secretos al informe**: si detectás una credencial en el repo, jamás
  la transcribas a `hallazgos.json` ni a `AUDITORIA.md`.
- **Reportar funciones por nombre sin mirar el contexto**: marcar `snprintf` o
  `memcpy` como inseguro sin comprobar que el largo ya está acotado
  correctamente dos líneas arriba.
- **Mezclar bugs sin impacto de seguridad**: un bug lógico en datos puramente
  internos sin implicación de seguridad corresponde a `correctness`, no a
  `security`.
