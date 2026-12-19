---
name: architecture-review
description: Revisión de arquitectura y diseño (categoría architecture): módulos, acoplamiento, estado global, contratos y docs. Cargala al auditar estructura.
license: Propietaria
source: propia (AgentKernel, T-10b)
---

# architecture-review

## Cuándo usarla

Cargá esta skill cuando el issue pida auditar arquitectura, fronteras entre
módulos, grafo de dependencias, estado global, contratos internos, puntos de
extensión o coherencia entre documentación y código
(`category = "architecture"`).

## Procedimiento paso a paso

1. **Mapeá el diseño del repositorio**: listá directorios, cabeceras o
   interfaces públicas, archivos fuente y documentación (`README`, `docs/`,
   comentarios de arquitectura) con `Glob`.
2. **Construí el mapa de dependencias con `Grep`**: buscá directivas de
   importación o inclusión (`#include`, `use`, `import`) para ver qué módulos
   dependen de cuáles y detectar ciclos o capas invertidas.
3. **Revisá las fronteras públicas primero**: leé las cabeceras o interfaces
   de cada módulo para entender qué tipos, funciones y estructuras se exponen
   y cuáles son privadas.
4. **Buscá estado global y acoplamiento oculto**: usá `Grep` para localizar
   variables globales mutables, `static` mutables a nivel de archivo o
   función, singletons y referencias cruzadas entre subsistemas que deberían
   ser independientes.
5. **Contrastá contratos y puntos de extensión**: comprobá si las
   responsabilidades están bien repartidas (por ejemplo, si el parser conoce
   detalles de salida o codegen, o si la lógica de dominio depende de E/S) y
   si los puntos de extensión son claros o exigen editar muchos archivos en
   paralelo.
6. **Verificá coherencia entre documentación y código**: compará lo que
   prometen la documentación, comentarios de cabecera o especificaciones con
   la implementación real del área.

## Lista de comprobación

- **Dependencias circulares o capas invertidas**: módulos de bajo nivel que
  dependen de módulos de alto nivel, o ciclos entre componentes que impiden
  compilarlos o probarlos por separado.
- **Fronteras permeables y acoplamiento fuerte**: exposición innecesaria de
  detalles internos de representación que obliga a los llamadores a manipular
  campos privados directamente.
- **Estado global mutable**: variables globales o estáticas mutables que
  rompen reentrancia, impiden múltiples instancias simultáneas, dificultan
  tests aislados o introducen dependencias implícitas de orden de
  inicialización.
- **Contratos internos ambiguos**: propiedad de memoria o recursos sin
  documentar ni garantizar en la interfaz (quién asigna y quién libera),
  convenciones de error inconsistentes entre módulos.
- **Responsabilidades mezcladas**: un mismo módulo que combina parsing, estado
  de runtime, formateo y E/S en las mismas funciones o estructuras.
- **Puntos de extensión rígidos**: agregar una nueva variante (por ejemplo, un
  nodo, instrucción o backend) exige tocar demasiados `switch` dispersos sin
  contrato central ni verificación de exhaustividad.
- **Deriva entre documentación y código**: documentos o comentarios de
  contrato que describen comportamiento, banderas, formatos o límites que ya
  no coinciden con el código actual.

## Revisión específica para C

- **Diseño de cabeceras (`.h`)**:
  - Falta de include guards (`#ifndef ... #define ... #endif`) o colisión de
    nombres de guard.
  - Cabeceras no autosuficientes: un `.h` que falla al compilarse solo porque
    depende de que el llamador haya incluido otro `.h` antes.
  - Exposición de `struct` completos en cabeceras públicas cuando un tipo
    opaco (`typedef struct foo foo_t;`) mantendría el invariante encapsulado.
  - Definiciones de funciones no `static inline` o variables sin `extern`
    dentro de `.h` (riesgo de símbolos duplicados al enlazar).
- **Visibilidad de símbolos**: funciones y tablas auxiliares en `.c` que
  deberían ser `static` y en cambio contaminan el espacio global de símbolos
  del enlazador.
- **Estado global y reentrancia**: uso de variables globales o `static`
  locales en parsers, tablas de símbolos, máquinas virtuales o manejadores de
  error (`jmp_buf`, buffers estáticos compartidos) en vez de pasar un contexto
  explícito (`ctx *`).
- **Propiedad de memoria en contratos de cabecera**: funciones que devuelven
  punteros sin dejar claro en el contrato si el llamador debe liberarlos
  (`free`), si apuntan a un arena o si viven solo hasta la siguiente llamada.
- **Acoplamiento por `extern` implícito o macros globales**: módulos que
  acceden a globales de otro `.c` mediante declaraciones `extern` sueltas en
  vez de usar la cabecera del módulo dueño, o macros sin prefijo que colisionan
  entre módulos.

## Qué cuenta como hallazgo y qué no

**Cuenta como hallazgo:**
- Dependencia circular real o inversión de capas verificada en los `#include`
  o imports.
- Estado global mutable que impide reentrancia, aislamiento en tests o
  múltiples instancias.
- Frontera rota o contrato de cabecera ambiguo o incumplido (por ejemplo,
  cabecera no autosuficiente, propiedad de memoria contradictoria, símbolos
  internos expuestos sin `static` en toda una capa).
- Contradicción concreta entre la documentación del proyecto y el código
  implementado.

**No cuenta como hallazgo:**
- Preferencias de arquitectura abstractas o patrones de moda sin un problema
  concreto observable en el repositorio.
- Pedir dividir un módulo chico y cohesivo solo por una regla arbitraria de
  cantidad de archivos.
- Quejas por documentación ausente de detalles triviales si no hay
  contradicción ni ambigüedad de contrato.

## Evidencia mínima exigible

- Archivo y línea exactos donde se materializa el problema arquitectónico (el
  `#include` cíclico, la variable global mutable, la cabecera con el contrato
  roto o la línea de documentación que contradice a la línea de código).
- Explicación concreta del impacto: qué acoplamiento crea, qué impide probar o
  cambiar de forma aislada, o qué contradicción exacta existe entre dos
  archivos (citando ambos).

## Severidad en esta disciplina

- `critical`: solo en casos extremos donde la arquitectura hace imposible
  sostener un invariante crítico de seguridad o integridad sin rediseñar la
  frontera (poco frecuente en `architecture`).
- `high`: estado global mutable en el núcleo que rompe reentrancia o corrompe
  estado entre ejecuciones sucesivas, ciclo de dependencias entre capas
  centrales que impide probar módulos clave, o contrato de propiedad de
  memoria contradictorio que induce fugas o UAF en llamadores.
- `medium`: cabeceras no autosuficientes o exposición de estructuras internas
  que acoplan múltiples módulos, responsabilidades mezcladas que dificultan
  aislar cambios, contradicción relevante entre documentación y comportamiento
  real.
- `low`: símbolos auxiliares de un archivo sin `static`, include guards
  inconsistentes, deriva menor de documentación en detalles secundarios.

## Cómo redactar el issue propuesto

- `title`: verbo en imperativo con cambio estructural acotado (por ejemplo:
  «Encapsular el estado mutable del lexer en una estructura de contexto en
  lugar de globales»).
- `body`: describí el acoplamiento o contradicción actual, proponé el cambio
  de diseño mínimo que resuelve el problema sin reescrituras especulativas, y
  fijá un criterio de aceptación comprobable (por ejemplo, qué dependencia
  desaparece, qué cabecera compila aislada o que dos instancias independientes
  pueden ejecutarse sin interferirse).
- `verify_cmd`: incluilo si el cambio tiene una verificación directa (por
  ejemplo `make test` o compilar una cabecera aislada con
  `cc -fsyntax-only`); si es principalmente documental o estructural sin
  chequeo automático, omitilo.

## Errores frecuentes del auditor

- **Proponer sobreingeniería**: recomendar capas de indirección, plugins o
  abstracciones genéricas que el proyecto no necesita.
- **No verificar la dirección real de las dependencias**: asumir acoplamiento
  por los nombres de carpetas sin comprobar los `#include`/imports reales.
- **Mezclar deuda local con arquitectura**: una función larga dentro de un
  solo archivo es `tech_debt`; la mezcla de responsabilidades entre dos
  subsistemas o el estado global compartido entre módulos es `architecture`.
- **Reportar cada archivo sin `static` por separado**: consolidá en un
  hallazgo por módulo o subsistema con la lista de símbolos en `evidence`.
