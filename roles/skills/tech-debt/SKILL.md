---
name: tech-debt
description: Revisión de deuda técnica, mantenibilidad y build (categoría tech_debt): duplicación, complejidad, código muerto y portabilidad. Cargala al evaluar deuda.
license: Propietaria
source: propia (AgentKernel, T-10b)
---

# tech-debt

## Cuándo usarla

Cargá esta skill cuando el issue pida auditar deuda técnica, mantenibilidad,
higiene del código, sistema de compilación, portabilidad o dependencias
(`category = "tech_debt"`).

## Procedimiento paso a paso

1. **Mapeá tamaño y estructura del área**: usá `Glob` para listar fuentes,
   cabeceras y archivos de build (`Makefile`, `CMakeLists.txt`, scripts). Si
   hace falta medir volumen, usá un comando de solo lectura como `wc -l` sobre
   los archivos del área para detectar archivos desmedidos.
2. **Inspeccioná el sistema de build primero**: leé el `Makefile` o
   equivalente completo para ver banderas del compilador, estándar declarado,
   dependencias implícitas, targets de limpieza e instalación, y suposiciones
   sobre el entorno.
3. **Buscá señales de deuda con `Grep`**: buscá marcadores `TODO`, `FIXME`,
   `HACK`, `XXX`, bloques comentados, `#if 0`, funciones largas, repetición
   de bloques lógicos y literales numéricos repetidos sin constante con nombre.
4. **Verificá código muerto con referencias cruzadas**: antes de marcar una
   función, macro, variable o cabecera como muerta, confirmá con `Grep` en
   todo el repositorio (incluidos tests, tablas de punteros a función y
   scripts de build) que no tenga consumidores.
5. **Evaluá portabilidad y fragilidad**: revisá extensiones específicas de un
   compilador o sistema operativo, rutas absolutas quemadas, scripts que
   asumen herramientas GNU en sistemas BSD/macOS o viceversa.
6. **Priorizá deuda con impacto real**: quedate con la deuda que dificulta
   cambios, oculta bugs o rompe la compilación en entornos estándar; descartá
   lo cosmético.

## Lista de comprobación

- **Duplicación no trivial**: lógica compleja copiada y pegada en dos o más
  lugares que ya divergió o corre riesgo alto de divergir al corregir bugs.
- **Funciones y archivos desmedidos**: funciones con cientos de líneas,
  anidamiento profundo o múltiples responsabilidades mezcladas que impiden
  razonar o probar por separado.
- **Código muerto confirmado**: funciones sin llamadores, ramas inalcanzables,
  bloques `#if 0`, banderas o definiciones obsoletas que confunden al lector.
- **Marcadores antiguos (`TODO`/`FIXME`/`HACK`)**: notas que señalan bugs
  conocidos, atajos temporales o restricciones rotas sin seguimiento.
- **Números mágicos y constantes dispersas**: límites de buffer, códigos de
  estado, tamaños de tabla o offsets repetidos como literales en varios sitios
  sin una fuente única.
- **Scripts de build y dependencias frágiles**: falta de seguimiento de
  dependencias de cabeceras, targets que no fallan ante errores, uso de
  variables de entorno no documentadas o herramientas no estándar sin
  comprobación.
- **Avisos del compilador silenciados o ausentes**: falta de niveles básicos
  de advertencia o casts/pragmas que esconden avisos legítimos.

## Revisión específica para C

- **Banderas del compilador y estándar**: revisá si el build fija un estándar
  explícito (`-std=c99`, `-std=c11`) junto con `-Wall -Wextra`. Detectá si
  `-Werror` está activado por defecto en builds de usuario (rompe al
  actualizar compilador) o si faltan avisos básicos que ocultarían bugs.
- **Funciones POSIX bajo estándar estricto**: bajo `-std=c99` sin
  `_POSIX_C_SOURCE` o `_XOPEN_SOURCE`, funciones como `strdup`, `getline`,
  `strtok_r`, `fileno`, `popen` o `clock_gettime` quedan sin prototipo o
  fallan al compilar en Linux/glibc aunque pasen en macOS o con `-std=gnu99`.
- **Dependencias de cabeceras en `Makefile`**: reglas de compilación
  `%.o: %.c` que no dependen de los `.h` (ni generan archivos `.d` con
  `-MMD -MP`) producen compilaciones incrementales inconsistentes al editar
  estructuras en cabeceras.
- **Suposiciones de plataforma**: uso de `long` asumiendo 64 bits o igual a
  `size_t`, suposición de endianness, tamaño de `int`/puntero, barras de ruta
  o comandos del shell no portables (`sed -i` distinto entre BSD y GNU,
  `echo -n`).
- **Compilación limpia y artefactos**: targets `clean` incompletos,
  compilación que escribe fuera del directorio de build o sin respetar
  `CC`/`CFLAGS`/`LDFLAGS` del entorno.
- **Extensiones del compilador**: arreglos de longitud cero, aritmética sobre
  `void *`, statement expressions `({ ... })` o `typeof` usadas sin guarda ni
  documentación de requisito GCC/Clang.

## Qué cuenta como hallazgo y qué no

**Cuenta como hallazgo:**
- Duplicación sustancial de lógica no trivial (especialmente si ya muestra
  divergencia).
- Build roto o inconsistente (por ejemplo, falta de dependencias de `.h`,
  incompatibilidad con `-std=c99` real, avisos graves ignorados).
- Funciones o archivos claramente desmedidos que concentran varias
  responsabilidades y bloquean pruebas unitarias.
- Código muerto verificado en todo el repositorio o `FIXME`/`HACK` que deja un
  riesgo abierto.

**No cuenta como hallazgo:**
- Preferencias estéticas de formato, estilo de llaves o convención de
  mayúsculas.
- Tres líneas parecidas que no justifican una abstracción prematura.
- `TODO` menores de ideas futuras sin impacto en la salud actual del código.

## Evidencia mínima exigible

- Ubicación exacta (`archivo:línea`) de la deuda y, si aplica, conteo concreto
  (líneas de la función, ubicaciones exactas de las copias duplicadas,
  resultados del `Grep` que confirman ausencia de referencias).
- Para problemas de build o portabilidad, la línea exacta del `Makefile`/
  fuente y, si se comprobó compilando en `/tmp`, el comando exacto y el
  diagnóstico del compilador (sin dejar archivos en el repo).

## Severidad en esta disciplina

- `critical`: no suele corresponder a `tech_debt` salvo que un script de build
  borre archivos indebidos o produzca binarios silenciosamente corruptos de
  forma habitual.
- `high`: build incremental roto por falta de dependencias de cabeceras en
  estructuras centrales, portabilidad rota que impide compilar en entornos
  POSIX estándar, o duplicación divergente donde una copia ya tiene un bug
  corregido solo en la otra.
- `medium`: función monolítica que mezcla varias capas e impide probar la
  lógica, falta de `-Wall -Wextra` con advertencias reales ocultas, constantes
  de tamaño duplicadas como números mágicos entre varios módulos, `FIXME`
  sobre comportamiento defectuoso conocido.
- `low`: código muerto aislado confirmado, `TODO` obsoleto, limpieza menor del
  `Makefile` (`clean` incompleto, variables duplicadas).

## Cómo redactar el issue propuesto

- `title`: verbo en imperativo y resultado concreto (por ejemplo: «Agregar
  dependencias automáticas de cabeceras con -MMD -MP en el Makefile»).
- `body`: explicá qué deuda existe, qué riesgo o fricción concreta genera, el
  alcance exacto de la refactorización acotada (sin reescribir todo el módulo)
  y el criterio de aceptación verificable.
- `verify_cmd`: incluilo cuando el cambio se pueda comprobar con el build o la
  suite (por ejemplo `make clean && make && make test` o un comando de
  compilación con banderas estrictas). Omitilo si la comprobación es puramente
  estructural.

## Errores frecuentes del auditor

- **Marcar código como muerto sin buscar bien**: olvidar punteros a función,
  macros que concatenan nombres (`##`), tablas de despacho o invocaciones
  desde tests o scripts.
- **Pedir abstracciones prematuras**: reportar tres líneas repetidas simples
  como deuda cuando extraer una función genérica empeoraría la claridad.
- **Confundir `tech_debt` con `architecture` o `correctness`**: un bug
  funcional concreto va en `correctness`; un problema de fronteras entre
  módulos o estado global compartido va en `architecture`.
- **Sugerir reescrituras totales**: proponer «reescribir el sistema de build
  en CMake» en vez de arreglar el defecto concreto del `Makefile` actual.
