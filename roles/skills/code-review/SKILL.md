---
name: code-review
description: Revisión de corrección de código (categoría correctness): bugs, límites, memoria, errores y concurrencia. Cargala al auditar lógica o implementación.
license: Propietaria
source: propia (AgentKernel, T-10b)
---

# code-review

## Cuándo usarla

Cargá esta skill cuando el issue pida auditar corrección funcional, manejo de
memoria, control de errores, lógica de negocio, compiladores, runtimes o
cualquier módulo de implementación donde importen los bugs reales
(`category = "correctness"`).

## Procedimiento paso a paso

1. **Delimitá el módulo**: listá los archivos del área con `Glob` y separá
   cabeceras/interfaces, código de implementación y tests asociados.
2. **Ubicá los puntos calientes con `Grep`**: buscá primero asignaciones
   dinámicas, operaciones de E/S, conversiones de tipo, bucles con índices
   manuales, manejo de errores (`return`, `goto`, `errno`, `unwrap`, `expect`)
   y primitivas de sincronización.
3. **Leé de afuera hacia adentro por rangos**: empezá por las definiciones de
   tipos y estructuras de datos para entender invariantes y propiedad de
   recursos; luego seguí las funciones de entrada hacia las auxiliares,
   leyendo en bloques acotados (por ejemplo de a 150–250 líneas).
4. **Rastreá el ciclo de vida de cada recurso y error**: para cada recurso
   adquirido (memoria, descriptores, locks, buffers), verificá todas las
   salidas anticipadas de la función.
5. **Contrastá con compilación o avisos si hace falta**: si el entorno permite
   compilar en un directorio temporal fuera del repo (por ejemplo `/tmp`),
   podés correr compilación con avisos estrictos para confirmar sospechas,
   dejando el árbol del repo intacto.
6. **Consolidá patrones repetidos**: si un mismo defecto se repite en varias
   funciones del mismo archivo o módulo, documentalo como un único hallazgo
   con la ocurrencia principal y la lista del resto en `evidence`.

## Lista de comprobación

- **Límites y desbordes**: índices fuera de rango, errores off-by-one en
  bucles y slices, truncamiento en conversiones de tamaño o signo.
- **Valores de retorno**: resultados de asignación, lectura, escritura,
  apertura de archivos, parseo o llamadas al sistema ignorados o comprobados
  de forma incompleta.
- **Ciclo de vida de recursos**: fugas en rutas de error, doble liberación,
  uso tras liberar o cierre duplicado de descriptores.
- **Punteros y referencias nulas**: desreferencia sin validar precondición o
  tras funciones que pueden devolver nulo.
- **Inicialización**: variables o campos de estructuras usados antes de
  inicializarse en alguna rama.
- **Manejo de errores y limpieza**: errores tragados en silencio, códigos de
  error sobreescritos antes de propagarse, estado parcial dejado a medio
  modificar tras fallar.
- **Invariantes de estado**: transiciones imposibles, contadores que
  desincronizan el largo real de una colección, recursión sin cota.
- **Concurrencia (si aplica)**: acceso compartido sin sincronización, orden
  inconsistente de locks (deadlock), condiciones de carrera check-then-act,
  señales que invocan funciones no async-signal-safe.

## Revisión específica para C

- **Memoria dinámica**: `malloc`, `calloc`, `realloc` sin comprobar `NULL`. En
  particular, el patrón `p = realloc(p, n)` que filtra el puntero original si
  falla, y `realloc(p, 0)` con comportamiento dependiente de implementación.
- **Uso tras liberar y doble liberación**: punteros que quedan colgados en
  estructuras tras `free`, o rutas de `goto cleanup` donde un puntero no
  inicializado a `NULL` se libera al fallar temprano.
- **Comportamiento indefinido (UB)**:
  - Desborde de enteros con signo (`int`, `long`) en aritmética o cálculo de
    índices.
  - Desplazamientos (`<<`, `>>`) por cantidad negativa o mayor/igual al ancho
    del tipo, o desplazamiento izquierdo de valores negativos.
  - Violaciones de strict aliasing (casteos entre punteros de tipos
    incompatibles en lugar de `memcpy`).
  - Desreferencia de puntero `NULL` o aritmética de punteros más allá de un
    elemento después del final del arreglo.
- **Cadenas y buffers**: falta de terminador `'\0'` tras `strncpy`/`snprintf`
  truncado, uso de `sprintf`/`strcpy`/`strcat` sobre buffers de tamaño fijo, o
  pasar `char` con signo directamente a funciones de `ctype.h` (`isspace`,
  `isdigit`) sin castear a `(unsigned char)`.
- **E/S y retorno de funciones estándar**: `fread`/`fwrite`/`fgets`/`fclose`/
  `fprintf` sin comprobar retorno ni `ferror`; `fseek`/`ftell` sin validar
  error; lectura de `getchar()`/`fgetc()` guardada en `char` en lugar de `int`
  (confunde `EOF` con `0xFF`).
- **Macros**: parámetros sin paréntesis en macros tipo función o evaluados más
  de una vez (efectos secundarios inesperados), y macros multilínea sin
  `do { ... } while (0)`.

## Qué cuenta como hallazgo y qué no

**Cuenta como hallazgo:**
- Un defecto concreto en una ruta alcanzable del código (aunque requiera un
  caso borde específico) que produce resultado incorrecto, caída, fuga
  relevante, UB o corrupción de estado.
- Una falla silenciosa de E/S o asignación que hace continuar la ejecución con
  estado inválido.

**No cuenta como hallazgo:**
- Preferencias de formato, nombres de variables, comentarios faltantes o
  estilo personal.
- Micro-optimizaciones especulativas sin defecto funcional.
- Defectos hipotéticos en código que no leíste o cuya precondición ya está
  garantizada por todos los llamadores verificados.

## Evidencia mínima exigible

- Archivo y número de línea exactos verificados en esta corrida.
- Secuencia concreta: qué valor o condición entra, qué líneas se ejecutan y
  qué fallo o comportamiento indefinido ocurre.
- Si el fallo se reproduce con compilación o un comando existente de tests,
  incluí el comando exacto y el fragmento clave de su salida (sin modificar el
  repo).
- Si hay ocurrencias duplicadas consolidadas, listá `archivo:línea` de las
  demás en `evidence`.

## Severidad en esta disciplina

- `critical`: corrupción de memoria, uso tras liberar, escritura fuera de
  límites o pérdida de datos alcanzable en ejecución normal o con entradas
  válidas del programa.
- `high`: desreferencia de `NULL` probable (por ejemplo `malloc`/`fopen` sin
  comprobar seguido de uso directo), fuga sostenida en un bucle principal, bug
  lógico que produce salida incorrecta en casos comunes, carrera de datos real.
- `medium`: bug en caso borde poco frecuente (archivos vacíos, entradas de
  largo máximo, enteros cercanos a límites), fuga acotada en ruta de error
  poco frecuente, retorno de `fclose`/`fflush` ignorado al escribir resultados.
- `low`: condición defensiva redundante o incompleta en ruta interna con
  llamadores hoy controlados, fuga puntual justo antes de terminar el proceso.

## Cómo redactar el issue propuesto

- `title`: verbo en imperativo + defecto + ubicación concreta (por ejemplo:
  «Comprobar retorno de realloc en vec_push antes de sobrescribir el puntero»).
- `body`: describí la causa raíz, el cambio esperado (corregir en la función
  compartida, no parchar cada llamador) y un criterio de aceptación medible
  (qué caso de prueba nuevo debe fallar antes y pasar después).
- `verify_cmd`: incluilo solo si existe un comando reproducible del proyecto
  (por ejemplo `make test` o un target puntual de tests/compilación con
  sanitizers) que confirme el arreglo; si no hay un comando directo, omitilo.

## Errores frecuentes del auditor

- **Reportar sin comprobar llamadores**: marcar un puntero como «puede ser
  NULL» sin revisar si la función es `static` y todos sus llamadores pasan
  direcciones válidas.
- **Inflar duplicados**: abrir 15 hallazgos distintos por el mismo patrón de
  `malloc` sin comprobar dentro del mismo archivo en vez de agruparlos.
- **Confundir estilo con bug**: reportar llaves, sangría o uso de `goto`
  limpio para manejo de errores en C como si fueran defectos.
- **Dejar artefactos de compilación**: compilar dentro del clon del repo para
  probar avisos y olvidar limpiar los `.o` o binarios, haciendo fallar el
  verificador de diff.
